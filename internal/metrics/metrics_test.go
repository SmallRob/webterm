package metrics

import (
	"math"
	"testing"
)

const sampleOut = `@time 2026-12-26 21:00:00
@host node-01
@kern 5.15.0-91-generic
@up 93784.55
@cores 8
@load 0.52 0.31 0.20
@cpu1 cpu  100 0 100 800 0 0 0 0 0 0
@cpu2 cpu  200 0 200 1400 0 0 0 0 0 0
@mem MemTotal: 1000000 kB MemAvailable: 400000 kB MemFree: 100000 kB Buffers: 1000 kB Cached: 2000 kB SReclaimable: 3000 kB SwapTotal: 100000 kB SwapFree: 50000 kB
@disk /dev/sda1 102400 51200 51200 50% /
@disk tmpfs 102400 0 102400 0% /run
@disk /dev/sdb1 2048000 1024000 1024000 50% /data
@disk overlay 102400 1024 101376 1% /var/lib/docker/overlay2/abc/merged
@disk Filesystem 1024-blocks Used Available Capacity Mounted on
@disk /dev/loop0 1024 1024 0 100% /snap/core/1
@end
`

func TestParseFull(t *testing.T) {
	st := Parse(sampleOut)
	if !st.complete {
		t.Fatal("收到 @end 应标记 complete")
	}
	if st.Hostname != "node-01" || st.Kernel != "5.15.0-91-generic" || st.Cores != 8 || st.Time != "2026-12-26 21:00:00" {
		t.Fatalf("基础字段不符: %+v", st)
	}
	if st.Uptime != "1d 2h 3m" || st.UptimeSec != 93784 {
		t.Fatalf("uptime 解析不符: %q %d", st.Uptime, st.UptimeSec)
	}
	if len(st.Load) != 3 || st.Load[0] != "0.52" || st.Load[2] != "0.20" {
		t.Fatalf("load 解析不符: %v", st.Load)
	}
	// 两次采样 dt=800, di=600 → 25%
	if math.Abs(st.CPUPercent-25.0) > 0.01 {
		t.Fatalf("CPU 使用率应为 25，实际 %v", st.CPUPercent)
	}
	if st.Mem.TotalKB != 1000000 || st.Mem.UsedKB != 600000 || math.Abs(st.Mem.Percent-60) > 0.01 {
		t.Fatalf("内存统计不符: %+v", st.Mem)
	}
	if st.Swap.TotalKB != 100000 || st.Swap.UsedKB != 50000 || math.Abs(st.Swap.Percent-50) > 0.01 {
		t.Fatalf("Swap 统计不符: %+v", st.Swap)
	}
	// 只剩 /dev 下的真实块设备，按容量降序：sdb1 → sda1
	if len(st.Disks) != 2 || st.Disks[0].Mount != "/data" || st.Disks[1].Mount != "/" {
		t.Fatalf("磁盘过滤/排序不符: %+v", st.Disks)
	}
	if st.Disks[0].Percent != 50 {
		t.Fatalf("磁盘占用不符: %+v", st.Disks[0])
	}
}

// TestParseIncomplete 没有 @end（脚本被中断或不是 Linux）时不算有效结果，百分比标记不可用。
func TestParseIncomplete(t *testing.T) {
	st := Parse("@time 2026-12-26 21:00:00\n@host macos\n")
	if st.complete {
		t.Fatal("没有 @end 不应标记 complete")
	}
	if st.CPUPercent != -1 || st.Mem.Percent != -1 || st.Swap.Percent != -1 {
		t.Fatalf("不可用的百分比应为 -1: cpu=%v mem=%v swap=%v", st.CPUPercent, st.Mem.Percent, st.Swap.Percent)
	}
	if st.Disks == nil || len(st.Disks) != 0 {
		t.Fatalf("磁盘应为空切片: %v", st.Disks)
	}
}

// TestParseMemFallback 没有 MemAvailable 时回退 total-free-buffers-cached-sreclaimable。
func TestParseMemFallback(t *testing.T) {
	out := "@mem MemTotal: 1000000 kB MemFree: 300000 kB Buffers: 50000 kB Cached: 100000 kB SReclaimable: 50000 kB\n@end\n"
	st := Parse(out)
	// used = 1000000 - (300000+50000+100000+50000) = 500000 → 50%
	if st.Mem.UsedKB != 500000 || math.Abs(st.Mem.Percent-50) > 0.01 {
		t.Fatalf("内存回退计算不符: %+v", st.Mem)
	}
	if st.Swap.Percent != -1 {
		t.Fatalf("无 Swap 数据应为 -1，实际 %v", st.Swap.Percent)
	}
}

// TestCPUSamplesInvalid 采样缺失或倒退时返回 -1，而不是算出离谱数值。
func TestCPUSamplesInvalid(t *testing.T) {
	if got := cpuPercent("", "cpu 1 2 3 4"); got != -1 {
		t.Fatalf("缺样本应返回 -1，实际 %v", got)
	}
	if got := cpuPercent("cpu 500 0 500 4000", "cpu 100 0 100 800"); got != -1 {
		t.Fatalf("样本倒退应返回 -1，实际 %v", got)
	}
	if got := cpuPercent("cpu 0 0 0 100", "cpu 0 0 0 200"); got != 0 {
		t.Fatalf("全空闲应为 0，实际 %v", got)
	}
}