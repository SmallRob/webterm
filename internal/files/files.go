// Package files 提供文件管理 HTTP 接口：列目录、下载、上传、建目录、删除。
//
// 所有接口都需要登录（由 main 的认证中间件保证），并且只操作主机清单里登记的目标。
package files

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"webterm/internal/audit"
	"webterm/internal/auth"
	"webterm/internal/inventory"
	"webterm/internal/sftpx"
)

// maxUpload 限制单次上传大小（字节）。
const maxUpload = 1 << 30 // 1 GiB

// remoteFS 是文件操作的最小接口：生产实现是 sftpx.Client，测试里可替换。
type remoteFS interface {
	Close()
	List(dir string) ([]sftpx.Entry, error)
	OpenFile(p string) (io.ReadCloser, int64, error)
	Save(dir, name string, r io.Reader) (int64, error)
	Mkdir(p string) error
	Remove(p string) error
}

// Handler 聚合文件相关接口。
type Handler struct {
	store *inventory.Store
	alog  *audit.Log
	open  func(*inventory.Host) (remoteFS, error)
}

// New 构造 Handler。
func New(store *inventory.Store, alog *audit.Log) *Handler {
	return &Handler{
		store: store,
		alog:  alog,
		open: func(h *inventory.Host) (remoteFS, error) {
			cli, err := sftpx.OpenWithin(h, 20*time.Second)
			if err != nil {
				return nil, err
			}
			return cli, nil
		},
	}
}

// open 解析 host 参数并建立连接；失败时已写好响应。
func (h *Handler) openFS(w http.ResponseWriter, r *http.Request, op string) (*inventory.Host, remoteFS, bool) {
	id := r.URL.Query().Get("host")
	host, ok := h.store.Get(id)
	if !ok {
		fail(w, http.StatusNotFound, "未知主机")
		return nil, nil, false
	}
	cli, err := h.open(host)
	if err != nil {
		h.alog.Write(map[string]any{"ev": "file_op", "op": op, "host": host.ID, "by": byOf(r), "err": err.Error()})
		fail(w, http.StatusBadGateway, "连接目标主机失败: "+err.Error())
		return nil, nil, false
	}
	return host, cli, true
}

// List 处理 GET /api/files?host=&path=
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	host, cli, ok := h.openFS(w, r, "list")
	if !ok {
		return
	}
	defer cli.Close()

	dir := sftpx.Clean(r.URL.Query().Get("path"))
	entries, err := cli.List(dir)
	if err != nil {
		fail(w, http.StatusBadRequest, "读取目录失败: "+err.Error())
		return
	}
	h.alog.Write(map[string]any{"ev": "file_op", "op": "list", "host": host.ID, "by": byOf(r), "path": dir, "n": len(entries)})
	reply(w, http.StatusOK, map[string]any{"ok": true, "path": dir, "parent": parentOf(dir), "entries": entries})
}

// Download 处理 GET /api/download?host=&path=
func (h *Handler) Download(w http.ResponseWriter, r *http.Request) {
	host, cli, ok := h.openFS(w, r, "download")
	if !ok {
		return
	}
	defer cli.Close()

	target := sftpx.Clean(r.URL.Query().Get("path"))
	rc, size, err := cli.OpenFile(target)
	if err != nil {
		fail(w, http.StatusBadRequest, "打开文件失败: "+err.Error())
		return
	}
	defer rc.Close()

	name := path.Base(target)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", itoa(size))
	w.Header().Set("Content-Disposition", `attachment; filename="`+safeName(name)+`"; filename*=UTF-8''`+url.PathEscape(name))
	n, err := io.Copy(w, rc)
	h.alog.Write(map[string]any{"ev": "file_op", "op": "download", "host": host.ID, "by": byOf(r), "path": target, "bytes": n, "err": errStr(err)})
}

// Upload 处理 POST /api/upload?host=&dir=&name=（请求体即文件内容）
func (h *Handler) Upload(w http.ResponseWriter, r *http.Request) {
	host, cli, ok := h.openFS(w, r, "upload")
	if !ok {
		return
	}
	defer cli.Close()

	dir := sftpx.Clean(r.URL.Query().Get("dir"))
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		fail(w, http.StatusBadRequest, "缺少文件名")
		return
	}
	body := http.MaxBytesReader(w, r.Body, maxUpload)
	n, err := cli.Save(dir, name, body)
	if err != nil {
		h.alog.Write(map[string]any{"ev": "file_op", "op": "upload", "host": host.ID, "by": byOf(r), "path": path.Join(dir, name), "ok": false, "err": err.Error()})
		fail(w, http.StatusInternalServerError, "写入失败: "+err.Error())
		return
	}
	h.alog.Write(map[string]any{"ev": "file_op", "op": "upload", "host": host.ID, "by": byOf(r), "path": path.Join(dir, name), "bytes": n, "ok": true})
	reply(w, http.StatusOK, map[string]any{"ok": true, "bytes": n})
}

// Mkdir 处理 POST /api/mkdir?host=&path=
func (h *Handler) Mkdir(w http.ResponseWriter, r *http.Request) {
	host, cli, ok := h.openFS(w, r, "mkdir")
	if !ok {
		return
	}
	defer cli.Close()

	target := sftpx.Clean(r.URL.Query().Get("path"))
	if target == "/" {
		fail(w, http.StatusBadRequest, "路径不合法")
		return
	}
	if err := cli.Mkdir(target); err != nil {
		fail(w, http.StatusBadRequest, "创建目录失败: "+err.Error())
		return
	}
	h.alog.Write(map[string]any{"ev": "file_op", "op": "mkdir", "host": host.ID, "by": byOf(r), "path": target})
	reply(w, http.StatusOK, map[string]any{"ok": true})
}

// Remove 处理 DELETE /api/files?host=&path=
func (h *Handler) Remove(w http.ResponseWriter, r *http.Request) {
	host, cli, ok := h.openFS(w, r, "remove")
	if !ok {
		return
	}
	defer cli.Close()

	target := sftpx.Clean(r.URL.Query().Get("path"))
	if err := cli.Remove(target); err != nil {
		h.alog.Write(map[string]any{"ev": "file_op", "op": "remove", "host": host.ID, "by": byOf(r), "path": target, "ok": false, "err": err.Error()})
		fail(w, http.StatusBadRequest, "删除失败: "+err.Error())
		return
	}
	h.alog.Write(map[string]any{"ev": "file_op", "op": "remove", "host": host.ID, "by": byOf(r), "path": target, "ok": true})
	reply(w, http.StatusOK, map[string]any{"ok": true})
}

// byOf 取当前登录账号名，写入审计事件；直接调用 handler 的单测没有身份时为空串。
func byOf(r *http.Request) string {
	if id, ok := auth.FromContext(r.Context()); ok {
		return id.Name
	}
	return ""
}

func parentOf(p string) string {
	if p == "/" {
		return "/"
	}
	return path.Dir(p)
}

func safeName(n string) string {
	return strings.NewReplacer(`"`, "_", "\\", "_", "\r", "", "\n", "").Replace(n)
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	reply(w, code, map[string]any{"ok": false, "error": msg})
}

func itoa(n int64) string {
	if n <= 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
