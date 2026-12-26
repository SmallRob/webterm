// Package metrics 通过一次性 SSH 命令采集 Linux 目标机的资源状态。
//
// 设计取向：不依赖 agent、不常驻连接；每次采集开一条短 SSH 会话执行只读脚本并解析。
// 目标不是 Linux（没有 /proc）时对应字段自然为空，CPU/内存百分比返回 -1 表示不可用。
package metrics

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"webterm/internal/inventory"
	"webterm/internal/sshx"
)

// Mem 是内存/交换分区统计（单位 KB）。
type Mem struct {
	TotalKB uint64  `json:"total_kb"`
	UsedKB  uint64  `json:"used_kb"`
	Percent float64 `json:"percent"` // -1 表示不可用
}

// Disk 是单个挂载点统计（单位 KB）。
type Disk struct {
	Fs      string  `json:"fs"`
	Mount   string  `json:"mount"`
	TotalKB uint64  `json:"total_kb"`
	UsedKB  uint64  `json:"used_kb"`
	Percent float64 `json:"percent"`
}

// Stats 是一次采集的快照。
type Stats struct {
	Time        string   `json:"time"`
	Hostname    string   `json:"hostname"`
	Kernel      string   `json:"kernel"`
	Uptime      string   `json:"uptime"`
	UptimeSec   int64    `json:"uptime_sec"`
	Cores       int      `json:"cores"`
	Load        []string `json:"load"`
	CPUPercent  float64  `json:"cpu_percent"`
	Mem         Mem      `json:"mem"`
	Swap        Mem      `json:"swap"`
	Disks       []Disk   `json:"disks"`
	CollectedAt string   `json:"collected_at"`

	complete bool // 收到 @end 才算脚本跑完
}

// probeScript 是只读采集脚本；每行 "@tag 值"，最后一行 "@end" 标记脚本跑完。
// CPU 使用率用 /proc/stat 两次采样（间隔 0.4s）的差值计算。
const probeScript = `export LC_ALL=C
echo "@time $(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
echo "@host $(hostname 2>/dev/null)"
echo "@kern $(uname -r 2>/dev/null)"
echo "@up $(cut -d' ' -f1 /proc/uptime 2>/dev/null)"
echo "@cores $(nproc 2>/dev/null)"
echo "@load $(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null)"
echo "@cpu1 $(grep '^cpu ' /proc/stat 2>/dev/null)"
sleep 0.4
echo "@cpu2 $(grep '^cpu ' /proc/stat 2>/dev/null)"
echo "@mem $(grep -E '^(MemTotal|MemAvailable|MemFree|Buffers|Cached|SReclaimable|SwapTotal|SwapFree):' /proc/meminfo 2>/dev/null | tr '\n' ' ')"
df -Pk 2>/dev/null | sed 's/^/@disk /'
echo "@end"
`

// Collect 连接目标主机并采集一次资源快照；d 为总时限（含连接、认证与执行）。
func Collect(h *inventory.Host, d time.Duration) (*Stats, error) {
	if h.Proto != "" && h.Proto != inventory.ProtoSSH {
		return nil, errors.New("仅 SSH 主机支持资源采集")
	}
	client, err := sshx.DialWithin(h, d)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("创建会话失败: %w", err)
	}
	defer sess.Close()

	type res struct {
		out []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		out, err := sess.CombinedOutput(probeScript)
		ch <- res{out, err}
	}()

	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case r := <-ch:
		if r.err != nil && len(r.out) == 0 {
			return nil, r.err
		}
		st := Parse(string(r.out))
		if !st.complete {
			return nil, errors.New("目标主机未按预期返回采集结果（可能不是 Linux 或 shell 受限）")
		}
		st.CollectedAt = time.Now().Format(time.RFC3339)
		return st, nil
	case <-timer.C:
		_ = sess.Close()
		return nil, errors.New("采集超时")
	}
}

// Parse 解析 probeScript 的输出。任何一段缺失都只影响对应字段，不产生半截错误数据。
func Parse(out string) *Stats {
	st := &Stats{CPUPercent: -1, Disks: []Disk{}}
	st.Mem.Percent, st.Swap.Percent = -1, -1
	var cpu1, cpu2, memRaw string

	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if !strings.HasPrefix(line, "@") {
			continue
		}
		tag, val, _ := strings.Cut(line, " ")
		val = strings.TrimSpace(val)
		switch tag {
		case "@time":
			st.Time = val
		case "@host":
			st.Hostname = val
		case "@kern":
			st.Kernel = val
		case "@up":
			if f, err := strconv.ParseFloat(val, 64); err == nil && f >= 0 {
				st.UptimeSec = int64(f)
				st.Uptime = humanUptime(st.UptimeSec)
			}
		case "@cores":
			if n, err := strconv.Atoi(val); err == nil {
				st.Cores = n
			}
		case "@load":
			if f := strings.Fields(val); len(f) >= 3 {
				st.Load = f[:3]
			} else if len(f) > 0 {
				st.Load = f
			}
		case "@cpu1":
			cpu1 = val
		case "@cpu2":
			cpu2 = val
		case "@mem":
			memRaw = val
		case "@disk":
			if d, ok := parseDisk(val); ok {
				st.Disks = append(st.Disks, d)
			}
		case "@end":
			st.complete = true
		}
	}

	st.CPUPercent = cpuPercent(cpu1, cpu2)
	applyMem(st, memRaw)
	sort.Slice(st.Disks, func(i, j int) bool { return st.Disks[i].TotalKB > st.Disks[j].TotalKB })
	if len(st.Disks) > 8 {
		st.Disks = st.Disks[:8]
	}
	return st
}

// parseDisk 解析 `df -Pk` 的一行（已带 @disk 前缀被剥掉）。
// 只保留挂载在 / 下的真实块设备（/dev/*），过滤 tmpfs、overlay、网络盘等。
func parseDisk(line string) (Disk, bool) {
	f := strings.Fields(line)
	if len(f) < 6 || f[0] == "Filesystem" {
		return Disk{}, false
	}
	fs := f[0]
	if !strings.HasPrefix(fs, "/dev/") || strings.HasPrefix(fs, "/dev/loop") {
		return Disk{}, false
	}
	total, err1 := strconv.ParseUint(f[1], 10, 64)
	used, err2 := strconv.ParseUint(f[2], 10, 64)
	if err1 != nil || err2 != nil || total == 0 {
		return Disk{}, false
	}
	mount := strings.Join(f[5:], " ")
	if !strings.HasPrefix(mount, "/") {
		return Disk{}, false
	}
	return Disk{
		Fs: fs, Mount: mount, TotalKB: total, UsedKB: used,
		Percent: round1(float64(used) / float64(total) * 100),
	}, true
}

// applyMem 解析 /proc/meminfo 的键值；内存优先按 MemAvailable 计算已用。
func applyMem(st *Stats, raw string) {
	f := strings.Fields(raw)
	kv := map[string]uint64{}
	for i := 0; i+1 < len(f); i++ {
		if !strings.HasSuffix(f[i], ":") {
			continue
		}
		if v, err := strconv.ParseUint(f[i+1], 10, 64); err == nil {
			kv[strings.TrimSuffix(f[i], ":")] = v
		}
	}
	if total := kv["MemTotal"]; total > 0 {
		used := uint64(0)
		if avail, ok := kv["MemAvailable"]; ok && avail > 0 && avail <= total {
			used = total - avail
		} else if free, ok := kv["MemFree"]; ok && free <= total {
			deduct := free + kv["Buffers"] + kv["Cached"] + kv["SReclaimable"]
			if deduct < total {
				used = total - deduct
			}
		}
		st.Mem = Mem{TotalKB: total, UsedKB: used, Percent: round1(float64(used) / float64(total) * 100)}
	}
	if total := kv["SwapTotal"]; total > 0 {
		used := uint64(0)
		if free, ok := kv["SwapFree"]; ok && free <= total {
			used = total - free
		}
		st.Swap = Mem{TotalKB: total, UsedKB: used, Percent: round1(float64(used) / float64(total) * 100)}
	}
}

// cpuPercent 由两次 /proc/stat cpu 行差值计算使用率；样本无效返回 -1。
func cpuPercent(a, b string) float64 {
	t1, i1, ok1 := cpuTicks(a)
	t2, i2, ok2 := cpuTicks(b)
	if !ok1 || !ok2 || t2 <= t1 || i2 < i1 {
		return -1
	}
	dt, di := t2-t1, i2-i1
	if di > dt {
		return 0
	}
	return round1(float64(dt-di) / float64(dt) * 100)
}

// cpuTicks 返回 (总节拍, 空闲节拍=idle+iowait)。
func cpuTicks(line string) (total, idle uint64, ok bool) {
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0, false
	}
	vals := make([]uint64, 0, len(f)-1)
	for _, s := range f[1:] {
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return 0, 0, false
		}
		vals = append(vals, v)
	}
	for _, v := range vals {
		total += v
	}
	idle = vals[3]
	if len(vals) > 4 {
		idle += vals[4]
	}
	return total, idle, true
}

func humanUptime(sec int64) string {
	if sec <= 0 {
		return ""
	}
	d := sec / 86400
	h := (sec % 86400) / 3600
	m := (sec % 3600) / 60
	parts := make([]string, 0, 3)
	if d > 0 {
		parts = append(parts, fmt.Sprintf("%dd", d))
	}
	if h > 0 {
		parts = append(parts, fmt.Sprintf("%dh", h))
	}
	parts = append(parts, fmt.Sprintf("%dm", m))
	return strings.Join(parts, " ")
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}