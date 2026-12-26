// Package audit 以 JSONL 追加方式记录会话事件，便于直接 grep / 灌库。
package audit

import (
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Log 是并发安全的追加日志。
type Log struct {
	mu sync.Mutex
	f  *os.File
}

// Open 打开（或创建）审计文件，追加写。
func Open(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &Log{f: f}, nil
}

// Write 写入一条事件；ts 自动补齐。
func (l *Log) Write(ev map[string]any) {
	if l == nil || l.f == nil {
		return
	}
	if _, ok := ev["ts"]; !ok {
		ev["ts"] = time.Now().Format(time.RFC3339)
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	l.mu.Lock()
	_, _ = l.f.Write(append(b, '\n'))
	l.mu.Unlock()
}

// Close 关闭文件。
func (l *Log) Close() error {
	if l == nil || l.f == nil {
		return nil
	}
	return l.f.Close()
}

// tailWindow 是倒读时最多读取的字节数（避免把整份审计读进内存）。
const tailWindow = 4 << 20

// Tail 读取最近 limit 条事件，按时间正序返回。
// 只从文件尾部倒读尾部窗口，单行损坏（半行写入）会被跳过而不会中断整体。
func Tail(path string, limit int) ([]map[string]any, error) {
	if limit <= 0 {
		limit = 100
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return []map[string]any{}, nil
		}
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	start := int64(0)
	if size > tailWindow {
		start = size - tailWindow
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(raw), "\n")
	out := make([]map[string]any, 0, limit)
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		ln := strings.TrimSpace(lines[i])
		if ln == "" || !strings.HasPrefix(ln, "{") {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(ln), &ev); err != nil {
			continue
		}
		out = append(out, ev)
	}
	// 倒读结果翻回正序
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}
