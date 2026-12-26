package desktop

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"webterm/internal/audit"
	"webterm/internal/auth"
	"webterm/internal/inventory"
)

const (
	rdpDialTimeout    = 15 * time.Second
	rdpTLSHandshake   = 15 * time.Second
	rdpFirstFrameWait = 30 * time.Second
	vncDialTimeout    = 10 * time.Second
)

// authorize 校验登录身份、角色、主机授权与协议匹配；失败时已写好 HTTP 响应。
func authorize(w http.ResponseWriter, r *http.Request, store *inventory.Store, proto string) (auth.Identity, *inventory.Host, bool) {
	ident, ok := auth.FromContext(r.Context())
	if !ok {
		http.Error(w, "未登录", http.StatusUnauthorized)
		return auth.Identity{}, nil, false
	}
	if !ident.CanOperate() {
		http.Error(w, "当前账号为只读，不能建立会话", http.StatusForbidden)
		return auth.Identity{}, nil, false
	}
	id := r.URL.Query().Get("host")
	host, ok := store.Get(id)
	if !ok {
		http.Error(w, "未知主机", http.StatusNotFound)
		return auth.Identity{}, nil, false
	}
	if !ident.CanHost(id) {
		http.Error(w, "无权访问该主机", http.StatusForbidden)
		return auth.Identity{}, nil, false
	}
	if host.Proto != proto {
		http.Error(w, "主机协议不匹配", http.StatusBadRequest)
		return auth.Identity{}, nil, false
	}
	return ident, host, true
}

func failRDP(ws *websocket.Conn, httpStatus int64) {
	_ = ws.SetWriteDeadline(time.Now().Add(desktopWriteWait))
	_ = ws.WriteMessage(websocket.BinaryMessage, BuildCleanPathError(1, httpStatus))
	_ = ws.Close()
}

// destinationHostPort 把 RDCleanPath 请求里的 destination 规整成 host:port（缺省 3389）。
func destinationHostPort(d string) string {
	d = strings.TrimSpace(d)
	if d == "" {
		return ""
	}
	if host, port, err := net.SplitHostPort(d); err == nil {
		return net.JoinHostPort(host, port)
	}
	return net.JoinHostPort(strings.Trim(d, "[]"), "3389")
}

// RDPHandler 返回 /ws/rdp 的 WebSocket 处理函数。
//
// 通道契约：WS 升级后浏览器先发一个二进制帧（RDCleanPath 请求），网关回一个二进制帧
// （响应或错误 PDU）；握手成功后同一 WebSocket 上双向中继 TLS 字节流。
func RDPHandler(store *inventory.Store, alog *audit.Log) http.HandlerFunc {
	up := websocket.Upgrader{ReadBufferSize: 64 << 10, WriteBufferSize: 64 << 10, CheckOrigin: sameOrigin}
	return func(w http.ResponseWriter, r *http.Request) {
		ident, host, ok := authorize(w, r, store, inventory.ProtoRDP)
		if !ok {
			return
		}
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		ws.SetReadLimit(desktopMaxFrame)

		sid := newSID()
		started := time.Now()
		addr := net.JoinHostPort(host.Addr, strconv.Itoa(host.Port))

		// 1) 等待浏览器端 IronRDP 发来的 RDCleanPath 请求
		_ = ws.SetReadDeadline(time.Now().Add(rdpFirstFrameWait))
		mt, first, err := ws.ReadMessage()
		if err != nil {
			return
		}
		if mt != websocket.BinaryMessage {
			failRDP(ws, 400)
			return
		}
		req, err := ParseCleanPathRequest(first)
		if err != nil {
			alog.Write(map[string]any{"ev": "desktop_fail", "proto": "rdp", "sid": sid, "host": host.ID, "by": ident.Name, "err": err.Error()})
			failRDP(ws, 400)
			return
		}

		// 2) 目标地址只认清单里的 addr:port，不采信请求体里的 destination，避免网关被当跳板
		if dst := destinationHostPort(req.Destination); dst != "" && dst != addr {
			alog.Write(map[string]any{"ev": "desktop_dest_mismatch", "proto": "rdp", "sid": sid, "host": host.ID, "by": ident.Name, "want": req.Destination})
		}

		// 3) TCP → X.224 → TLS 握手
		x224Resp, certs, tlsConn, err := rdpHandshake(host, addr, req.X224)
		if err != nil {
			alog.Write(map[string]any{"ev": "desktop_fail", "proto": "rdp", "sid": sid, "host": host.ID, "addr": addr, "by": ident.Name, "err": err.Error()})
			failRDP(ws, 502)
			return
		}
		defer tlsConn.Close()

		// 4) 回发 RDCleanPath 响应（含 X.224 响应与服务器证书链）
		_ = ws.SetWriteDeadline(time.Now().Add(desktopWriteWait))
		if err := ws.WriteMessage(websocket.BinaryMessage, BuildCleanPathResponse(addr, x224Resp, certs)); err != nil {
			return
		}
		alog.Write(map[string]any{"ev": "desktop_open", "proto": "rdp", "sid": sid, "host": host.ID, "addr": addr, "by": ident.Name})

		// 5) WebSocket ↔ TLS 双向中继
		err = pipe(ws, tlsConn)
		alog.Write(map[string]any{"ev": "desktop_close", "proto": "rdp", "sid": sid, "host": host.ID, "sec": int(time.Since(started).Seconds()), "err": errString(err)})
	}
}

// rdpHandshake 在裸 TCP 上完成 X.224 协商与 TLS 握手，返回 X.224 响应、服务器证书链与 TLS 连接。
func rdpHandshake(host *inventory.Host, addr string, x224 []byte) ([]byte, [][]byte, *tls.Conn, error) {
	raw, err := net.DialTimeout("tcp", addr, rdpDialTimeout)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("连接 RDP 服务器 %s 失败: %v", addr, err)
	}

	// X.224 阶段仍为明文，必须在 TLS 之前完成
	_ = raw.SetDeadline(time.Now().Add(rdpDialTimeout))
	if _, err := raw.Write(x224); err != nil {
		_ = raw.Close()
		return nil, nil, nil, fmt.Errorf("发送 X.224 Connection Request 失败: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := raw.Read(buf)
	if err != nil || n == 0 {
		_ = raw.Close()
		return nil, nil, nil, fmt.Errorf("读取 X.224 Connection Confirm 失败: %v", err)
	}
	x224Resp := append([]byte(nil), buf[:n]...)
	_ = raw.SetDeadline(time.Time{})

	// RDP 服务器普遍使用自签名证书：代理侧不做校验，证书链原样交给浏览器端处理。
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName:         host.Addr,
		InsecureSkipVerify: true, // 证书由浏览器端（IronRDP）按自身策略校验
		MinVersion:         tls.VersionTLS10,
	})
	ctx, cancel := context.WithTimeout(context.Background(), rdpTLSHandshake)
	defer cancel()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, nil, nil, fmt.Errorf("RDP 服务器 TLS 握手失败: %v", err)
	}
	var certs [][]byte
	for _, c := range tlsConn.ConnectionState().PeerCertificates {
		certs = append(certs, c.Raw)
	}
	return x224Resp, certs, tlsConn, nil
}

// VNCHandler 返回 /ws/vnc 的 WebSocket 处理函数：WS 与 VNC 的 TCP 端口之间透明转发字节。
func VNCHandler(store *inventory.Store, alog *audit.Log) http.HandlerFunc {
	up := websocket.Upgrader{ReadBufferSize: 64 << 10, WriteBufferSize: 64 << 10, CheckOrigin: sameOrigin}
	return func(w http.ResponseWriter, r *http.Request) {
		ident, host, ok := authorize(w, r, store, inventory.ProtoVNC)
		if !ok {
			return
		}
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()

		sid := newSID()
		started := time.Now()
		addr := net.JoinHostPort(host.Addr, strconv.Itoa(host.Port))

		conn, err := net.DialTimeout("tcp", addr, vncDialTimeout)
		if err != nil {
			alog.Write(map[string]any{"ev": "desktop_fail", "proto": "vnc", "sid": sid, "host": host.ID, "addr": addr, "by": ident.Name, "err": err.Error()})
			_ = ws.SetWriteDeadline(time.Now().Add(desktopWriteWait))
			_ = ws.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseInternalServerErr, "连接 VNC 服务器失败"))
			return
		}
		alog.Write(map[string]any{"ev": "desktop_open", "proto": "vnc", "sid": sid, "host": host.ID, "addr": addr, "by": ident.Name})

		err = pipe(ws, conn)
		alog.Write(map[string]any{"ev": "desktop_close", "proto": "vnc", "sid": sid, "host": host.ID, "sec": int(time.Since(started).Seconds()), "err": errString(err)})
	}
}