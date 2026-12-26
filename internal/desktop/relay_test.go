package desktop

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"webterm/internal/auth"
	"webterm/internal/inventory"
)

func hostStore(t *testing.T, hosts []inventory.Host) *inventory.Store {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hosts.json")
	b, err := json.Marshal(hosts)
	if err != nil {
		t.Fatalf("序列化主机清单失败: %v", err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatalf("写主机清单失败: %v", err)
	}
	st, err := inventory.Load(p)
	if err != nil {
		t.Fatalf("加载主机清单失败: %v", err)
	}
	return st
}

// withIdentity 模拟 api 层鉴权中间件写入登录身份。
func withIdentity(h http.HandlerFunc, ident auth.Identity) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h(w, r.WithContext(auth.WithIdentity(r.Context(), ident)))
	}
}

func dialWS(t *testing.T, ts *httptest.Server, path string) *websocket.Conn {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + path
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("WS 握手失败: %v", err)
	}
	t.Cleanup(func() { _ = ws.Close() })
	_ = ws.SetReadDeadline(time.Now().Add(20 * time.Second))
	return ws
}

var opsIdent = auth.Identity{Name: "ops1", Role: auth.RoleOperator, Hosts: []string{"*"}}

// TestVNCRelayEcho：VNC 通道是透明字节管道，发什么回来什么。
func TestVNCRelayEcho(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	store := hostStore(t, []inventory.Host{
		{ID: "vnc1", Proto: inventory.ProtoVNC, Addr: "127.0.0.1", Port: port, Password: "pw"},
		{ID: "ssh1", Proto: inventory.ProtoSSH, Addr: "127.0.0.1", Port: 22, User: "root"},
	})
	ts := httptest.NewServer(withIdentity(VNCHandler(store, nil), opsIdent))
	defer ts.Close()

	ws := dialWS(t, ts, "/ws/vnc?host=vnc1")
	if err := ws.WriteMessage(websocket.BinaryMessage, []byte("RFB 003.008\n")); err != nil {
		t.Fatalf("发送失败: %v", err)
	}
	mt, data, err := ws.ReadMessage()
	if err != nil {
		t.Fatalf("读取失败: %v", err)
	}
	if mt != websocket.BinaryMessage || string(data) != "RFB 003.008\n" {
		t.Fatalf("回显不符: type=%d data=%q", mt, data)
	}
}

// TestDesktopAuthorize：只读账号、未授权主机、协议不匹配都在升级前被拒绝。
func TestDesktopAuthorize(t *testing.T) {
	store := hostStore(t, []inventory.Host{
		{ID: "vnc1", Proto: inventory.ProtoVNC, Addr: "127.0.0.1", Port: 5900},
		{ID: "ssh1", Proto: inventory.ProtoSSH, Addr: "127.0.0.1", Port: 22, User: "root"},
		{ID: "win1", Proto: inventory.ProtoRDP, Addr: "127.0.0.1", Port: 3389},
	})

	cases := []struct {
		name   string
		ident  auth.Identity
		path   string
		status int
	}{
		{"只读账号", auth.Identity{Name: "viewer1", Role: auth.RoleViewer, Hosts: []string{"*"}}, "/ws/vnc?host=vnc1", http.StatusForbidden},
		{"未授权主机", auth.Identity{Name: "ops2", Role: auth.RoleOperator, Hosts: []string{"win1"}}, "/ws/vnc?host=vnc1", http.StatusForbidden},
		{"协议不匹配", opsIdent, "/ws/vnc?host=ssh1", http.StatusBadRequest},
		{"未知主机", opsIdent, "/ws/vnc?host=nope", http.StatusNotFound},
		{"RDP 协议不匹配", opsIdent, "/ws/rdp?host=vnc1", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var h http.HandlerFunc
			if strings.HasPrefix(c.path, "/ws/rdp") {
				h = withIdentity(RDPHandler(store, nil), c.ident)
			} else {
				h = withIdentity(VNCHandler(store, nil), c.ident)
			}
			ts := httptest.NewServer(h)
			defer ts.Close()
			wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + c.path
			_, resp, err := websocket.DefaultDialer.Dial(wsURL, nil)
			if err == nil {
				t.Fatalf("应被拒绝，实际握手成功")
			}
			if resp == nil || resp.StatusCode != c.status {
				got := 0
				if resp != nil {
					got = resp.StatusCode
				}
				t.Fatalf("期望 HTTP %d，实际 %d (%v)", c.status, got, err)
			}
		})
	}
}

// fakeRDPServer 起一个最小 RDP 端点：读 X.224 请求 → 回 Connection Confirm → TLS 握手 → 回显。
func fakeRDPServer(t *testing.T) (int, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成证书密钥失败: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fake-rdp"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("签发证书失败: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	// X.224 Connection Confirm（TPKT + TPDU + RDP Negotiation Response）
	confirm := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1024)
				if _, err := c.Read(buf); err != nil {
					return
				}
				if _, err := c.Write(confirm); err != nil {
					return
				}
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
				if err := tc.Handshake(); err != nil {
					return
				}
				_, _ = io.Copy(tc, tc)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, confirm
}

// TestRDPHandshakeAndRelay 端到端验证 RDP 通道：
// RDCleanPath 请求 → 网关完成 X.224 + TLS 握手 → 回传响应与证书链 → WS 上中继解密后的 RDP 流。
//
// TLS 在网关终结（证书链已回传给浏览器端做校验），因此浏览器侧在 WS 上收发的是明文 RDP 字节。
func TestRDPHandshakeAndRelay(t *testing.T) {
	port, confirm := fakeRDPServer(t)
	store := hostStore(t, []inventory.Host{{
		ID: "win1", Proto: inventory.ProtoRDP, Addr: "127.0.0.1", Port: port,
		User: "Administrator", Password: "pw", Domain: "CORP",
	}})
	ts := httptest.NewServer(withIdentity(RDPHandler(store, nil), opsIdent))
	defer ts.Close()

	ws := dialWS(t, ts, "/ws/rdp?host=win1")
	ws.SetReadLimit(8 << 20)

	// 1) 发 RDCleanPath 请求（首帧）
	x224Req := []byte{0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00}
	if err := ws.WriteMessage(websocket.BinaryMessage, buildReq("198.51.100.7:3389", x224Req)); err != nil {
		t.Fatalf("发送 RDCleanPath 请求失败: %v", err)
	}

	// 2) 读 RDCleanPath 响应：X.224 响应、证书链、实际连接地址
	mt, resp, err := ws.ReadMessage()
	if err != nil {
		t.Fatalf("读取 RDCleanPath 响应失败: %v", err)
	}
	if mt != websocket.BinaryMessage {
		t.Fatalf("响应应为二进制帧，实际类型 %d", mt)
	}
	f := rcpFields(t, resp)
	if !bytes.Equal(f[ctxX224PDU].val, confirm) {
		t.Fatalf("x224 响应不符: %x", f[ctxX224PDU].val)
	}
	wantAddr := net.JoinHostPort("127.0.0.1", itoa(port))
	if string(f[ctxServerAddr].val) != wantAddr {
		t.Fatalf("server_addr 应为清单地址 %s（不采信请求里的 destination），实际 %q", wantAddr, f[ctxServerAddr].val)
	}
	chain := f[ctxServerCerts]
	if chain.tag != tagSequence || len(chain.val) == 0 {
		t.Fatalf("证书链为空或格式不对")
	}

	// 3) TLS 由网关终结：浏览器侧在 WS 上收发的是解密后的 RDP 明文，直接回显验证
	payload := []byte("ping-rdp")
	if err := ws.WriteMessage(websocket.BinaryMessage, payload); err != nil {
		t.Fatalf("发送明文数据失败: %v", err)
	}
	mt2, got, err := ws.ReadMessage()
	if err != nil {
		t.Fatalf("读取回显失败: %v", err)
	}
	if mt2 != websocket.BinaryMessage || !bytes.Equal(got, payload) {
		t.Fatalf("回显不符: type=%d data=%q", mt2, got)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}