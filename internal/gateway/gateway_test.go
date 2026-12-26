package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"

	"webterm/internal/inventory"
)

// fakeSSH 起一个最小 SSH 服务：接受任意 pty/shell，回显 READY 后把输入原样送回。
func fakeSSH(t *testing.T) int {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("构造 signer 失败: %v", err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "tester" && string(pass) == "secret" {
				return nil, nil
			}
			return nil, fmt.Errorf("认证失败")
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				conn, chans, reqs := mustServerConn(nc, cfg)
				if conn == nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc2 := range chans {
					if nc2.ChannelType() != "session" {
						_ = nc2.Reject(ssh.UnknownChannelType, "仅支持 session")
						continue
					}
					ch, chReqs, err := nc2.Accept()
					if err != nil {
						continue
					}
					go func() {
						for req := range chReqs {
							switch req.Type {
							case "pty-req", "window-change":
								_ = req.Reply(true, nil)
							case "shell":
								_ = req.Reply(true, nil)
								go func() {
									_, _ = io.WriteString(ch, "READY\r\n")
									_, _ = io.Copy(ch, ch)
									_ = ch.Close()
								}()
							default:
								_ = req.Reply(false, nil)
							}
						}
					}()
				}
			}()
		}
	}()

	return ln.Addr().(*net.TCPAddr).Port
}

func mustServerConn(nc net.Conn, cfg *ssh.ServerConfig) (*ssh.ServerConn, <-chan ssh.NewChannel, <-chan *ssh.Request) {
	conn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		_ = nc.Close()
		return nil, nil, nil
	}
	return conn, chans, reqs
}

// TestTerminalBridge 端到端验证：WebSocket -> SSH -> 回显。
func TestTerminalBridge(t *testing.T) {
	port := fakeSSH(t)

	store, err := inventory.Load(writeHosts(t, port))
	if err != nil {
		t.Fatalf("加载主机清单失败: %v", err)
	}

	srv := httptest.NewServer(Handler(store, nil))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws?host=fake&cols=100&rows=30"
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("WS 握手失败: %v", err)
	}
	defer ws.Close()
	_ = ws.SetReadDeadline(time.Now().Add(10 * time.Second))

	// 1) 应收到 state=ready
	var sawReady bool
	for !sawReady {
		var m outMsg
		if err := ws.ReadJSON(&m); err != nil {
			t.Fatalf("读取 ready 失败: %v", err)
		}
		if m.T == "state" && m.S == "ready" {
			sawReady = true
		}
		if m.T == "err" {
			t.Fatalf("建连报错: %s", m.M)
		}
	}

	// 2) 应收到 READY 横幅
	if got := readUntil(t, ws, "READY"); !strings.Contains(got, "READY") {
		t.Fatalf("未收到 READY 横幅，实际: %q", got)
	}

	// 3) 输入应被回显
	payload := base64.StdEncoding.EncodeToString([]byte("hello-webterm\n"))
	if err := ws.WriteJSON(inMsg{T: "in", D: payload}); err != nil {
		t.Fatalf("发送输入失败: %v", err)
	}
	if got := readUntil(t, ws, "hello-webterm"); !strings.Contains(got, "hello-webterm") {
		t.Fatalf("回显不符，实际: %q", got)
	}
}

func readUntil(t *testing.T, ws *websocket.Conn, want string) string {
	t.Helper()
	var sb strings.Builder
	for i := 0; i < 50; i++ {
		var m outMsg
		if err := ws.ReadJSON(&m); err != nil {
			t.Fatalf("读取出错(等待 %q): %v", want, err)
		}
		if m.T != "out" {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(m.D)
		if err != nil {
			t.Fatalf("base64 解码失败: %v", err)
		}
		sb.Write(b)
		if strings.Contains(sb.String(), want) {
			return sb.String()
		}
	}
	return sb.String()
}

func writeHosts(t *testing.T, port int) string {
	t.Helper()
	list := []map[string]any{{
		"id": "fake", "name": "fake", "addr": "127.0.0.1", "port": port,
		"user": "tester", "password": "secret",
	}}
	b, err := json.Marshal(list)
	if err != nil {
		t.Fatalf("序列化主机清单失败: %v", err)
	}
	path := t.TempDir() + "/hosts.json"
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatalf("写主机清单失败: %v", err)
	}
	return path
}
