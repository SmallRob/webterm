package files

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"webterm/internal/inventory"
	"webterm/internal/sftpx"
)

// fakeFS 是与 sftpx.Client 同形的本地实现，把 "/x" 映射到临时根目录下的 x。
// 用于在不起 SSH/SFTP 服务的前提下验证 HTTP 层逻辑。
type fakeFS struct{ root string }

func (f *fakeFS) Close() {}

func (f *fakeFS) local(p string) string {
	return filepath.Join(f.root, filepath.FromSlash(sftpx.Clean(p)))
}

func (f *fakeFS) List(dir string) ([]sftpx.Entry, error) {
	ents, err := os.ReadDir(f.local(dir))
	if err != nil {
		return nil, err
	}
	out := make([]sftpx.Entry, 0, len(ents))
	for _, e := range ents {
		info, err := e.Info()
		if err != nil {
			return nil, err
		}
		out = append(out, sftpx.Entry{
			Name:  e.Name(),
			Size:  info.Size(),
			Mode:  info.Mode().String(),
			MTime: info.ModTime().Format("2006-01-02 15:04:05"),
			IsDir: e.IsDir(),
		})
	}
	return out, nil
}

func (f *fakeFS) OpenFile(p string) (io.ReadCloser, int64, error) {
	loc := f.local(p)
	st, err := os.Stat(loc)
	if err != nil {
		return nil, 0, err
	}
	fh, err := os.Open(loc)
	if err != nil {
		return nil, 0, err
	}
	return fh, st.Size(), nil
}

func (f *fakeFS) Save(dir, name string, r io.Reader) (int64, error) {
	base := path.Base(strings.ReplaceAll(name, "\x00", ""))
	if base == "." || base == "/" || base == "" {
		return 0, os.ErrInvalid
	}
	if err := os.MkdirAll(f.local(dir), 0o755); err != nil {
		return 0, err
	}
	fh, err := os.Create(filepath.Join(f.local(dir), base))
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(fh, r)
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	return n, err
}

func (f *fakeFS) Mkdir(p string) error { return os.MkdirAll(f.local(p), 0o755) }

func (f *fakeFS) Remove(p string) error {
	if sftpx.Clean(p) == "/" {
		return os.ErrPermission
	}
	return os.Remove(f.local(p))
}

func newTestHandler(t *testing.T) (*Handler, *fakeFS) {
	t.Helper()
	root := t.TempDir()
	list := []map[string]any{{"id": "fake", "name": "fake", "addr": "192.0.2.10", "port": 22, "user": "u", "password": "p"}}
	b, _ := json.Marshal(list)
	hp := filepath.Join(t.TempDir(), "hosts.json")
	if err := os.WriteFile(hp, b, 0o600); err != nil {
		t.Fatalf("写主机清单失败: %v", err)
	}
	store, err := inventory.Load(hp)
	if err != nil {
		t.Fatalf("加载主机清单失败: %v", err)
	}
	fs := &fakeFS{root: root}
	h := New(store, nil)
	h.open = func(*inventory.Host) (remoteFS, error) { return fs, nil }
	return h, fs
}

func do(t *testing.T, fn http.HandlerFunc, method, target string, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	fn(rec, httptest.NewRequest(method, target, body))
	return rec
}

// TestFileLifecycle 覆盖 建目录 → 上传 → 列目录 → 下载 → 删除。
func TestFileLifecycle(t *testing.T) {
	h, fs := newTestHandler(t)

	if rec := do(t, h.Mkdir, http.MethodPost, "/api/mkdir?host=fake&path=/work/logs", nil); rec.Code != 200 {
		t.Fatalf("建目录失败: %d %s", rec.Code, rec.Body.String())
	}
	if st, err := os.Stat(filepath.Join(fs.root, "work", "logs")); err != nil || !st.IsDir() {
		t.Fatalf("目标端目录未创建: %v", err)
	}

	content := []byte("hello sftp\n第二行\n")
	rec := do(t, h.Upload, http.MethodPost, "/api/upload?host=fake&dir=/work/logs&name=a.txt", bytes.NewReader(content))
	if rec.Code != 200 {
		t.Fatalf("上传失败: %d %s", rec.Code, rec.Body.String())
	}
	got, err := os.ReadFile(filepath.Join(fs.root, "work", "logs", "a.txt"))
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("落盘内容不符: %v %q", err, got)
	}

	rec = do(t, h.List, http.MethodGet, "/api/files?host=fake&path=/work", nil)
	if rec.Code != 200 {
		t.Fatalf("列目录失败: %d %s", rec.Code, rec.Body.String())
	}
	var lr struct {
		OK      bool   `json:"ok"`
		Path    string `json:"path"`
		Parent  string `json:"parent"`
		Entries []struct {
			Name  string `json:"name"`
			IsDir bool   `json:"is_dir"`
			Size  int64  `json:"size"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &lr); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if !lr.OK || lr.Path != "/work" || lr.Parent != "/" {
		t.Fatalf("路径信息不符: %+v", lr)
	}
	if len(lr.Entries) != 1 || lr.Entries[0].Name != "logs" || !lr.Entries[0].IsDir {
		t.Fatalf("目录项不符: %+v", lr.Entries)
	}

	rec = do(t, h.Download, http.MethodGet, "/api/download?host=fake&path=/work/logs/a.txt", nil)
	if rec.Code != 200 {
		t.Fatalf("下载失败: %d %s", rec.Code, rec.Body.String())
	}
	if !bytes.Equal(rec.Body.Bytes(), content) {
		t.Fatalf("下载内容不符: %q", rec.Body.String())
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "a.txt") {
		t.Fatalf("缺少 Content-Disposition: %q", cd)
	}
	if cl := rec.Header().Get("Content-Length"); cl != itoa(int64(len(content))) {
		t.Fatalf("Content-Length 不符: %q", cl)
	}

	if rec := do(t, h.Remove, http.MethodDelete, "/api/files?host=fake&path=/work/logs/a.txt", nil); rec.Code != 200 {
		t.Fatalf("删除文件失败: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h.Remove, http.MethodDelete, "/api/files?host=fake&path=/work/logs", nil); rec.Code != 200 {
		t.Fatalf("删除目录失败: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(fs.root, "work", "logs")); !os.IsNotExist(err) {
		t.Fatalf("目录未被删除: %v", err)
	}
}

// TestPathTraversal 校验 .. 被规范化、上传名只取基名。
func TestPathTraversal(t *testing.T) {
	h, fs := newTestHandler(t)

	if rec := do(t, h.Mkdir, http.MethodPost, "/api/mkdir?host=fake&path=/a/../../etc/evil", nil); rec.Code != 200 {
		t.Fatalf("建目录失败: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(fs.root, "etc", "evil")); err != nil {
		t.Fatalf("规范化后的目录未创建: %v", err)
	}
	// 不允许越出根目录：上级目录里不应出现 evil
	if _, err := os.Stat(filepath.Join(filepath.Dir(fs.root), "evil")); err == nil {
		t.Fatalf("发生路径越界写入")
	}

	if rec := do(t, h.Upload, http.MethodPost, "/api/upload?host=fake&dir=/etc&name=../../pwn.txt", strings.NewReader("x")); rec.Code != 200 {
		t.Fatalf("上传失败: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(fs.root, "etc", "pwn.txt")); err != nil {
		t.Fatalf("上传应落在 /etc 下的基名: %v", err)
	}
}

// TestRemoveRootRejected 根目录不可删除。
func TestRemoveRootRejected(t *testing.T) {
	h, _ := newTestHandler(t)
	rec := do(t, h.Remove, http.MethodDelete, "/api/files?host=fake&path=/", nil)
	if rec.Code == 200 {
		t.Fatalf("删除根目录不应成功: %s", rec.Body.String())
	}
}

// TestUnknownHost 未登记的主机直接 404，不会去拨号。
func TestUnknownHost(t *testing.T) {
	h, _ := newTestHandler(t)
	rec := do(t, h.List, http.MethodGet, "/api/files?host=nope&path=/", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("期望 404，实际 %d", rec.Code)
	}
}
