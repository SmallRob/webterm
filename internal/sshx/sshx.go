// Package sshx 统一 SSH 拨号与认证，供终端网关、文件传输与资源采集复用。
package sshx

import (
	"errors"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"

	"webterm/internal/inventory"
)

// Addr 返回 host:port 形式的目标地址。
func Addr(h *inventory.Host) string {
	return net.JoinHostPort(h.Addr, strconv.Itoa(h.Port))
}

// Dial 建立到目标主机的 SSH 连接（调用方负责 Close）。
func Dial(h *inventory.Host) (*ssh.Client, error) {
	cfg := &ssh.ClientConfig{
		User: h.User,
		Auth: authMethods(h),
		// 内网自建场景不校验指纹；上公网前应替换为 known_hosts 校验，见 README「安全边界」。
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         12 * time.Second,
	}
	return ssh.Dial("tcp", Addr(h), cfg)
}

// DialWithin 在总时限内完成 TCP、握手与认证。
//
// ssh.Dial 的 Timeout 只约束 TCP 拨号；握手阶段（版本交换、认证）对端半通不通时会一直挂着，
// 所以再加一层整体超时，超时后丢弃迟到返回的连接。
func DialWithin(h *inventory.Host, d time.Duration) (*ssh.Client, error) {
	type res struct {
		c   *ssh.Client
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := Dial(h)
		ch <- res{c: c, err: err}
	}()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-time.After(d):
		go func() {
			if r := <-ch; r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, errors.New("连接目标主机超时")
	}
}

func authMethods(h *inventory.Host) []ssh.AuthMethod {
	var methods []ssh.AuthMethod
	if h.Password != "" {
		methods = append(methods, ssh.Password(h.Password))
	}
	if h.PrivateKey != "" {
		var (
			signer ssh.Signer
			err    error
		)
		if h.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(h.PrivateKey), []byte(h.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(h.PrivateKey))
		}
		if err == nil {
			methods = append(methods, ssh.PublicKeys(signer))
		}
	}
	return methods
}