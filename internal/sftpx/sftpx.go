// Package sftpx 封装基于 SSH 的 SFTP 文件操作，供 HTTP 层调用。
//
// 每次请求独立建立连接（无连接池）：实现简单、异常时不会留下半死连接，
// 代价是每次操作多一次 SSH 握手，内网可接受；高频场景再引入池化。
package sftpx

import (
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/pkg/sftp"

	"webterm/internal/inventory"
	"webterm/internal/sshx"
)

// Entry 是目录项的下发结构。
type Entry struct {
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	Mode  string `json:"mode"`
	MTime string `json:"mtime"`
	IsDir bool   `json:"is_dir"`
}

// Client 是一次请求生命周期内的 SFTP 客户端。
type Client struct {
	sf   *sftp.Client
	conn *sftpConn
}

type sftpConn struct{ close func() error }

// Close 释放连接。
func (c *Client) Close() {
	if c == nil {
		return
	}
	if c.sf != nil {
		_ = c.sf.Close()
	}
	if c.conn != nil && c.conn.close != nil {
		_ = c.conn.close()
	}
}

// Open 连接目标主机并建立 SFTP 子系统。
func Open(h *inventory.Host) (*Client, error) {
	cli, err := sshx.Dial(h)
	if err != nil {
		return nil, err
	}
	sf, err := sftp.NewClient(cli)
	if err != nil {
		_ = cli.Close()
		return nil, err
	}
	return &Client{sf: sf, conn: &sftpConn{close: cli.Close}}, nil
}

// OpenWithin 在超时上限内建立连接。
//
// ssh.Dial 的 Timeout 只约束 TCP 拨号；握手阶段（版本交换、认证、sftp 子系统协商）
// 若对端半通不通会一直挂着，所以这里再加一层整体超时，超时后丢弃迟到返回的连接。
func OpenWithin(h *inventory.Host, d time.Duration) (*Client, error) {
	type res struct {
		c   *Client
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := Open(h)
		ch <- res{c: c, err: err}
	}()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-time.After(d):
		go func() {
			if r := <-ch; r.c != nil {
				r.c.Close()
			}
		}()
		return nil, errors.New("连接目标主机超时")
	}
}

// Clean 规范化远端路径：始终以 / 开头，消掉 . 与 ..。
func Clean(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	p = strings.ReplaceAll(p, "\x00", "")
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = path.Clean(p)
	if p == "." {
		return "/"
	}
	return p
}

// List 列出目录内容，目录在前、同类按名称排序。
func (c *Client) List(dir string) ([]Entry, error) {
	infos, err := c.sf.ReadDir(Clean(dir))
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(infos))
	for _, fi := range infos {
		out = append(out, Entry{
			Name:  fi.Name(),
			Size:  fi.Size(),
			Mode:  fi.Mode().String(),
			MTime: fi.ModTime().Format("2006-01-02 15:04:05"),
			IsDir: fi.IsDir(),
		})
	}
	// 目录优先，然后按名字（大小写不敏感）
	for i := 1; i < len(out); i++ {
		for j := i; j > 0; j-- {
			a, b := out[j-1], out[j]
			if less(b, a) {
				out[j-1], out[j] = b, a
				continue
			}
			break
		}
	}
	return out, nil
}

func less(a, b Entry) bool {
	if a.IsDir != b.IsDir {
		return a.IsDir
	}
	return strings.ToLower(a.Name) < strings.ToLower(b.Name)
}

// OpenFile 打开远端文件用于下载，同时返回大小。
func (c *Client) OpenFile(p string) (io.ReadCloser, int64, error) {
	f, err := c.sf.Open(Clean(p))
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

// Save 把 r 写入 dir/name，返回写入字节数。name 只取基名，避免路径穿越。
func (c *Client) Save(dir, name string, r io.Reader) (int64, error) {
	base := path.Base(strings.ReplaceAll(name, "\x00", ""))
	if base == "." || base == "/" || base == "" {
		return 0, os.ErrInvalid
	}
	f, err := c.sf.Create(path.Join(Clean(dir), base))
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return n, err
}

// Mkdir 递归创建目录。
func (c *Client) Mkdir(p string) error {
	return c.sf.MkdirAll(Clean(p))
}

// Remove 删除文件或目录（目录须为空）。
func (c *Client) Remove(p string) error {
	target := Clean(p)
	if target == "/" {
		return os.ErrPermission
	}
	st, err := c.sf.Stat(target)
	if err != nil {
		return err
	}
	if st.IsDir() {
		return c.sf.RemoveDirectory(target)
	}
	return c.sf.Remove(target)
}
