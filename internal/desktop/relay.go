package desktop

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	desktopWriteWait = 15 * time.Second
	desktopPongWait  = 75 * time.Second
	desktopPingEvery = 30 * time.Second
	desktopMaxFrame  = 8 << 20
	relayBufSize     = 64 << 10
)

// wsWriter 串行化 WebSocket 写操作（gorilla 不允许并发写）。
type wsWriter struct {
	mu sync.Mutex
	ws *websocket.Conn
}

func (w *wsWriter) write(mt int, data []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.ws.SetWriteDeadline(time.Now().Add(desktopWriteWait))
	return w.ws.WriteMessage(mt, data)
}

// pipe 在 WebSocket 二进制帧与 TCP/TLS 连接之间做双向中继，直到任一侧关闭。
func pipe(ws *websocket.Conn, rwc net.Conn) error {
	w := &wsWriter{ws: ws}
	ws.SetReadLimit(desktopMaxFrame)
	_ = ws.SetReadDeadline(time.Now().Add(desktopPongWait))
	ws.SetPongHandler(func(string) error {
		return ws.SetReadDeadline(time.Now().Add(desktopPongWait))
	})

	errCh := make(chan error, 3)
	done := make(chan struct{})
	defer close(done)

	// 目标机 → 浏览器
	go func() {
		buf := make([]byte, relayBufSize)
		for {
			n, err := rwc.Read(buf)
			if n > 0 {
				if werr := w.write(websocket.BinaryMessage, buf[:n]); werr != nil {
					errCh <- werr
					return
				}
			}
			if err != nil {
				errCh <- err
				return
			}
		}
	}()

	// 浏览器 → 目标机（只转发二进制帧）
	go func() {
		for {
			mt, data, err := ws.ReadMessage()
			if err != nil {
				errCh <- err
				return
			}
			if mt != websocket.BinaryMessage || len(data) == 0 {
				continue
			}
			if _, err := rwc.Write(data); err != nil {
				errCh <- err
				return
			}
		}
	}()

	// 保活：周期性 Ping，避免空闲会话被浏览器或反代掐断
	go func() {
		t := time.NewTicker(desktopPingEvery)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if err := w.write(websocket.PingMessage, nil); err != nil {
					errCh <- err
					return
				}
			}
		}
	}()

	err := <-errCh
	_ = rwc.Close()
	_ = ws.Close()
	return err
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

func newSID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "sid-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}