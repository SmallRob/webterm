// Package gateway 负责浏览器 WebSocket 与 SSH 会话之间的桥接，并做命令级审计。
//
// 自有协议（JSON 文本帧）：
//
//	客户端 -> 服务端 : {"t":"in","d":"<base64 输入>"} / {"t":"win","cols":120,"rows":32} / {"t":"bye"}
//	服务端 -> 客户端 : {"t":"out","d":"<base64 输出>"} / {"t":"state","s":"ready|closed"} / {"t":"err","m":"..."}
package gateway

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"

	"webterm/internal/audit"
	"webterm/internal/auth"
	"webterm/internal/inventory"
	"webterm/internal/sshx"
)

const (
	writeWait  = 10 * time.Second
	pongWait   = 75 * time.Second
	pingPeriod = 30 * time.Second
	maxPayload = 1 << 20
	maxCmdLine = 4096
)

type inMsg struct {
	T    string `json:"t"`
	D    string `json:"d,omitempty"`
	Cols int    `json:"cols,omitempty"`
	Rows int    `json:"rows,omitempty"`
}

type outMsg struct {
	T string `json:"t"`
	D string `json:"d,omitempty"`
	S string `json:"s,omitempty"`
	M string `json:"m,omitempty"`
}

// conn 串行化所有写操作（gorilla 不允许并发写）。
type conn struct {
	mu sync.Mutex
	ws *websocket.Conn
}

func (c *conn) send(m outMsg) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(writeWait))
	_ = c.ws.WriteJSON(m)
}

// Write 实现 io.Writer：SSH 输出经 base64 后推给浏览器。
func (c *conn) Write(p []byte) (int, error) {
	c.send(outMsg{T: "out", D: base64.StdEncoding.EncodeToString(p)})
	return len(p), nil
}

// Handler 返回终端 WebSocket 处理函数。
func Handler(store *inventory.Store, alog *audit.Log) http.HandlerFunc {
	up := websocket.Upgrader{
		ReadBufferSize:  8192,
		WriteBufferSize: 8192,
		CheckOrigin:     sameOrigin,
	}
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("host")
		host, ok := store.Get(id)
		if !ok {
			http.Error(w, "未知主机", http.StatusNotFound)
			return
		}
		cols := atoiOr(r.URL.Query().Get("cols"), 120)
		rows := atoiOr(r.URL.Query().Get("rows"), 32)
		by := ""
		if ident, ok := auth.FromContext(r.Context()); ok {
			by = ident.Name
		}

		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		ws.SetReadLimit(maxPayload)

		c := &conn{ws: ws}
		sid := newSID()
		started := time.Now()
		addr := sshx.Addr(host)

		client, err := sshx.Dial(host)
		if err != nil {
			c.send(outMsg{T: "err", M: "SSH 连接失败: " + err.Error()})
			alog.Write(map[string]any{"ev": "dial_fail", "sid": sid, "host": host.ID, "addr": addr, "by": by, "err": err.Error()})
			return
		}
		defer client.Close()

		sess, err := client.NewSession()
		if err != nil {
			c.send(outMsg{T: "err", M: "创建会话失败: " + err.Error()})
			return
		}
		defer sess.Close()

		if err := sess.RequestPty("xterm-256color", rows, cols, ssh.TerminalModes{
			ssh.ECHO:          1,
			ssh.TTY_OP_ISPEED: 14400,
			ssh.TTY_OP_OSPEED: 14400,
		}); err != nil {
			c.send(outMsg{T: "err", M: "申请终端失败: " + err.Error()})
			return
		}

		stdin, err := sess.StdinPipe()
		if err != nil {
			c.send(outMsg{T: "err", M: "获取输入通道失败"})
			return
		}
		sess.Stdout = c
		sess.Stderr = c

		if err := sess.Shell(); err != nil {
			c.send(outMsg{T: "err", M: "启动 shell 失败: " + err.Error()})
			return
		}

		c.send(outMsg{T: "state", S: "ready"})
		alog.Write(map[string]any{"ev": "session_open", "sid": sid, "host": host.ID, "addr": addr, "user": host.User, "by": by, "cols": cols, "rows": rows})

		cmd := &cmdBuf{log: alog, sid: sid, host: host.ID, user: host.User, by: by}
		go readLoop(ws, stdin, sess, cmd)
		go pingLoop(c)

		_ = sess.Wait()
		cmd.flush() // 收尾：没有以换行结尾的最后一条命令也要落审计
		alog.Write(map[string]any{"ev": "session_close", "sid": sid, "host": host.ID, "addr": addr, "by": by, "sec": int(time.Since(started).Seconds()), "cmds": cmd.count})
		c.send(outMsg{T: "state", S: "closed"})
	}
}

type stdinWriter interface {
	Write([]byte) (int, error)
}

func readLoop(ws *websocket.Conn, stdin stdinWriter, sess *ssh.Session, cmd *cmdBuf) {
	for {
		var m inMsg
		if err := ws.ReadJSON(&m); err != nil {
			return
		}
		switch m.T {
		case "in":
			b, err := base64.StdEncoding.DecodeString(m.D)
			if err != nil {
				continue
			}
			cmd.feed(b) // 命令级审计：转发前先解析输入行
			if _, err := stdin.Write(b); err != nil {
				return
			}
		case "win":
			if m.Cols > 0 && m.Rows > 0 {
				_ = sess.WindowChange(m.Rows, m.Cols)
			}
		case "bye":
			return
		}
	}
}

func pingLoop(c *conn) {
	t := time.NewTicker(pingPeriod)
	defer t.Stop()
	for range t.C {
		c.mu.Lock()
		_ = c.ws.SetWriteDeadline(time.Now().Add(writeWait))
		err := c.ws.WriteMessage(websocket.PingMessage, nil)
		c.mu.Unlock()
		if err != nil {
			return
		}
	}
}

// cmdBuf 按行切分终端输入，产出可读的命令记录。
//
// 只还原"用户实际回车的那一行"：处理退格、Ctrl-C、CR/LF，剔除 ANSI 转义序列；
// 不尝试还原 Tab 补全后的完整命令，审计以输入的原样文本为准。
type cmdBuf struct {
	log   *audit.Log
	sid   string
	host  string
	user  string
	by    string
	line  []byte
	count int
}

func (b *cmdBuf) feed(p []byte) {
	for _, ch := range p {
		switch {
		case ch == '\r' || ch == '\n':
			b.flush()
		case ch == 0x7f || ch == 0x08:
			if n := len(b.line); n > 0 {
				b.line = b.line[:n-1]
			}
		case ch == 0x03: // Ctrl-C 丢弃当前行
			b.line = b.line[:0]
		case ch == 0x1b: // ESC：留给 cleanLine 处理
			if len(b.line) < maxCmdLine {
				b.line = append(b.line, ch)
			}
		default:
			if len(b.line) < maxCmdLine {
				b.line = append(b.line, ch)
			}
		}
	}
}

func (b *cmdBuf) flush() {
	s := cleanLine(b.line)
	b.line = b.line[:0]
	if s == "" {
		return
	}
	b.count++
	b.log.Write(map[string]any{"ev": "cmd", "sid": b.sid, "host": b.host, "user": b.user, "by": b.by, "cmd": s, "seq": b.count})
}

// cleanLine 去掉 ANSI 转义序列与控制字符，压缩连续空白。
func cleanLine(raw []byte) string {
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == 0x1b {
			if i+1 < len(raw) && raw[i+1] == '[' {
				i += 2
				for i < len(raw) && !(raw[i] >= 0x40 && raw[i] <= 0x7e) {
					i++
				}
				continue
			}
			if i+1 < len(raw) && raw[i+1] == ']' {
				i += 2
				for i < len(raw) && raw[i] != 0x07 {
					i++
				}
				continue
			}
			continue
		}
		if c < 0x20 || c == 0x7f {
			continue
		}
		out = append(out, c)
	}
	res := make([]byte, 0, len(out))
	lastSpace := false
	for _, c := range out {
		if c == ' ' || c == '\t' {
			if lastSpace {
				continue
			}
			lastSpace = true
			res = append(res, ' ')
			continue
		}
		lastSpace = false
		res = append(res, c)
	}
	return string(trimSpace(res))
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && b[0] == ' ' {
		b = b[1:]
	}
	for len(b) > 0 && b[len(b)-1] == ' ' {
		b = b[:len(b)-1]
	}
	return b
}

func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return u.Host == r.Host
}

func atoiOr(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func newSID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "sid-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b)
}
