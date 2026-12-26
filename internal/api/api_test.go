package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"webterm/internal/audit"
	"webterm/internal/auth"
	"webterm/internal/config"
	"webterm/internal/inventory"
)

type testEnv struct {
	ts   *httptest.Server
	dir  string
	alog *audit.Log
}

func newEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()

	hostsPath := filepath.Join(dir, "hosts.json")
	hostsJSON := `[
	  {"id":"h1","name":"SSH 主机","proto":"ssh","addr":"127.0.0.1","port":22,"user":"root","password":"ssh-pw"},
	  {"id":"h2","name":"Windows 主机","proto":"rdp","addr":"127.0.0.1","port":3389,"user":"Administrator","password":"rdp-pw","domain":"CORP"},
	  {"id":"h3","name":"VNC 主机","proto":"vnc","addr":"127.0.0.1","port":5900,"password":"vnc-pw"}
	]`
	if err := os.WriteFile(hostsPath, []byte(hostsJSON), 0o600); err != nil {
		t.Fatalf("写主机清单失败: %v", err)
	}
	hosts, err := inventory.Load(hostsPath)
	if err != nil {
		t.Fatalf("加载主机清单失败: %v", err)
	}

	usersPath := filepath.Join(dir, "users.json")
	users, err := auth.LoadUsers(usersPath)
	if err != nil {
		t.Fatalf("加载用户库失败: %v", err)
	}
	hash, err := auth.HashPassword("admin-pass-1")
	if err != nil {
		t.Fatalf("生成哈希失败: %v", err)
	}
	if err := users.SeedAdmin("admin", hash); err != nil {
		t.Fatalf("seed admin 失败: %v", err)
	}

	auditPath := filepath.Join(dir, "audit.jsonl")
	alog, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("打开审计失败: %v", err)
	}
	t.Cleanup(func() { _ = alog.Close() })

	www := filepath.Join(dir, "web")
	if err := os.MkdirAll(www, 0o755); err != nil {
		t.Fatalf("建静态目录失败: %v", err)
	}
	_ = os.WriteFile(filepath.Join(www, "index.html"), []byte("<html>webterm-test</html>"), 0o600)
	_ = os.WriteFile(filepath.Join(www, "app.js"), []byte("console.log('wt')"), 0o600)

	cfg := &config.Config{
		Listen: "127.0.0.1:0", SessionTTLMin: 60, MaxLoginFail: 5, LockMinutes: 10,
		HostsFile: hostsPath, UsersFile: usersPath, AuditFile: auditPath, WWWRoot: www,
	}
	am := auth.NewManager(users, time.Hour, 5, time.Minute)
	srv := New(cfg, hosts, users, am, alog)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	return &testEnv{ts: ts, dir: dir, alog: alog}
}

type apiResp struct {
	code int
	body map[string]any
	raw  []byte
	hdr  http.Header
}

func newClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("创建 cookie jar 失败: %v", err)
	}
	return &http.Client{Jar: jar, Timeout: 10 * time.Second}
}

func (e *testEnv) call(t *testing.T, c *http.Client, method, path string, body any) apiResp {
	t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		jb, err := json.Marshal(b)
		if err != nil {
			t.Fatalf("序列化请求体失败: %v", err)
		}
		rd = bytes.NewReader(jb)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, rd)
	if err != nil {
		t.Fatalf("构造请求失败: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s 失败: %v", method, path, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := apiResp{code: res.StatusCode, raw: raw, hdr: res.Header}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

func (e *testEnv) login(t *testing.T, c *http.Client, user, pass string) apiResp {
	t.Helper()
	return e.call(t, c, "POST", "/api/login", map[string]string{"user": user, "password": pass})
}

func userOf(t *testing.T, r apiResp) map[string]any {
	t.Helper()
	u, _ := r.body["user"].(map[string]any)
	if u == nil {
		t.Fatalf("响应里没有 user 对象: %s", r.raw)
	}
	return u
}

func TestLoginAndRoles(t *testing.T) {
	e := newEnv(t)

	// 未登录
	anon := newClient(t)
	if r := e.call(t, anon, "GET", "/api/hosts", nil); r.code != http.StatusUnauthorized {
		t.Fatalf("未登录访问应 401，实际 %d", r.code)
	}
	if r := e.call(t, anon, "GET", "/ws?host=h1", nil); r.code != http.StatusUnauthorized {
		t.Fatalf("未登录访问 WS 应 401，实际 %d", r.code)
	}

	// 错误密码
	if r := e.login(t, anon, "admin", "wrong-pass"); r.code != http.StatusUnauthorized {
		t.Fatalf("错误密码应 401，实际 %d", r.code)
	}

	// 管理员登录
	adm := newClient(t)
	r := e.login(t, adm, "admin", "admin-pass-1")
	if r.code != 200 || userOf(t, r)["role"] != "admin" {
		t.Fatalf("管理员登录失败: %d %s", r.code, r.raw)
	}
	if r := e.call(t, adm, "GET", "/api/session", nil); r.code != 200 || userOf(t, r)["user"] != "admin" {
		t.Fatalf("会话信息不符: %d %s", r.code, r.raw)
	}

	// 管理员建 operator（仅授权 h1）与 viewer（授权 h1、h2）
	if r := e.call(t, adm, "POST", "/api/users", map[string]any{
		"user": "ops1", "display": "运维一号", "password": "ops-pass-01", "role": "operator", "hosts": []string{"h1"},
	}); r.code != 200 {
		t.Fatalf("创建 operator 失败: %d %s", r.code, r.raw)
	}
	if r := e.call(t, adm, "POST", "/api/users", map[string]any{
		"user": "view1", "password": "view-pass-01", "role": "viewer", "hosts": []string{"h1", "h2"},
	}); r.code != 200 {
		t.Fatalf("创建 viewer 失败: %d %s", r.code, r.raw)
	}

	// operator：只见授权主机
	ops := newClient(t)
	if r := e.login(t, ops, "ops1", "ops-pass-01"); r.code != 200 {
		t.Fatalf("operator 登录失败: %d %s", r.code, r.raw)
	}
	r = e.call(t, ops, "GET", "/api/hosts", nil)
	hosts, _ := r.body["hosts"].([]any)
	if r.code != 200 || len(hosts) != 1 {
		t.Fatalf("operator 应只看到 1 台授权主机: %d %s", r.code, r.raw)
	}
	if r := e.call(t, ops, "GET", "/api/files?host=h2&path=/", nil); r.code != http.StatusForbidden {
		t.Fatalf("operator 访问未授权主机应 403，实际 %d", r.code)
	}
	if r := e.call(t, ops, "GET", "/api/connect-info?host=h2", nil); r.code != http.StatusForbidden {
		t.Fatalf("operator 取未授权主机桌面凭据应 403，实际 %d", r.code)
	}
	if r := e.call(t, ops, "GET", "/api/connect-info?host=h1", nil); r.code != http.StatusBadRequest {
		t.Fatalf("SSH 主机不应下发桌面凭据: %d %s", r.code, r.raw)
	}
	if r := e.call(t, ops, "GET", "/api/users", nil); r.code != http.StatusForbidden {
		t.Fatalf("operator 访问用户管理应 403，实际 %d", r.code)
	}
	if r := e.call(t, ops, "POST", "/api/hosts", map[string]any{"id": "x1", "addr": "192.0.2.1", "user": "u"}); r.code != http.StatusForbidden {
		t.Fatalf("operator 改主机清单应 403，实际 %d", r.code)
	}
	if r := e.call(t, ops, "GET", "/api/audit?limit=10", nil); r.code != 200 {
		t.Fatalf("operator 可看审计，实际 %d", r.code)
	}
	if r := e.call(t, ops, "GET", "/ws?host=h2", nil); r.code != http.StatusForbidden {
		t.Fatalf("operator 访问未授权主机 WS 应 403，实际 %d", r.code)
	}
	if r := e.call(t, ops, "GET", "/ws?host=h1&cols=80&rows=24", nil); r.code != http.StatusBadRequest && r.code != http.StatusNotFound && r.code != http.StatusInternalServerError {
		// h1 协议匹配（ssh），会尝试升级 WebSocket；非 WS 请求被 Upgrade 拒绝 → 400
		t.Fatalf("协议匹配的 WS 入口不应被权限层拦截，实际 %d %s", r.code, r.raw)
	}

	// viewer：可看不可操作
	view := newClient(t)
	if r := e.login(t, view, "view1", "view-pass-01"); r.code != 200 {
		t.Fatalf("viewer 登录失败: %d %s", r.code, r.raw)
	}
	r = e.call(t, view, "GET", "/api/hosts", nil)
	hosts, _ = r.body["hosts"].([]any)
	if r.code != 200 || len(hosts) != 2 {
		t.Fatalf("viewer 应看到 2 台授权主机: %d %s", r.code, r.raw)
	}
	if r := e.call(t, view, "POST", "/api/mkdir?host=h1&path=/x", nil); r.code != http.StatusForbidden {
		t.Fatalf("viewer 写文件应 403，实际 %d", r.code)
	}
	if r := e.call(t, view, "DELETE", "/api/files?host=h1&path=/x", nil); r.code != http.StatusForbidden {
		t.Fatalf("viewer 删文件应 403，实际 %d", r.code)
	}
	if r := e.call(t, view, "GET", "/api/connect-info?host=h2", nil); r.code != http.StatusForbidden {
		t.Fatalf("viewer 取桌面凭据应 403，实际 %d", r.code)
	}
	if r := e.call(t, view, "GET", "/ws?host=h1", nil); r.code != http.StatusForbidden {
		t.Fatalf("viewer 建会话应 403，实际 %d", r.code)
	}
	if r := e.call(t, view, "GET", "/api/audit", nil); r.code != http.StatusForbidden {
		t.Fatalf("viewer 看审计应 403，实际 %d", r.code)
	}

	// 管理员给 operator 追加 h2 授权后，无需重新登录即可取 RDP 凭据
	if r := e.call(t, adm, "PUT", "/api/users/ops1", map[string]any{"hosts": []string{"h1", "h2", "h3"}}); r.code != 200 {
		t.Fatalf("改授权失败: %d %s", r.code, r.raw)
	}
	r = e.call(t, ops, "GET", "/api/connect-info?host=h2", nil)
	if r.code != 200 || r.body["password"] != "rdp-pw" || r.body["domain"] != "CORP" || r.body["proto"] != "rdp" {
		t.Fatalf("RDP 连接凭据不符: %d %s", r.code, r.raw)
	}
	r = e.call(t, ops, "GET", "/api/connect-info?host=h3", nil)
	if r.code != 200 || r.body["password"] != "vnc-pw" || r.body["proto"] != "vnc" {
		t.Fatalf("VNC 连接凭据不符: %d %s", r.code, r.raw)
	}
	// 协议不匹配的 WS 入口
	if r := e.call(t, ops, "GET", "/ws/rdp?host=h1", nil); r.code != http.StatusBadRequest {
		t.Fatalf("RDP 入口访问 SSH 主机应 400，实际 %d %s", r.code, r.raw)
	}

	// 审计记录带操作人
	raw, _ := os.ReadFile(filepath.Join(e.dir, "audit.jsonl"))
	text := string(raw)
	for _, want := range []string{`"ev":"login_ok"`, `"by":"ops1"`, `"ev":"connect_info"`, `"ev":"user_add"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("审计缺少 %s:\n%s", want, text)
		}
	}
}

func TestHostCRUD(t *testing.T) {
	e := newEnv(t)
	adm := newClient(t)
	if r := e.login(t, adm, "admin", "admin-pass-1"); r.code != 200 {
		t.Fatalf("登录失败: %d", r.code)
	}

	// 新增 RDP 主机：默认端口 3389，响应为脱敏视图
	r := e.call(t, adm, "POST", "/api/hosts", map[string]any{
		"id": "h4", "name": "新机", "proto": "rdp", "addr": "192.0.2.40", "user": "Administrator", "password": "p4",
	})
	if r.code != 200 {
		t.Fatalf("新增主机失败: %d %s", r.code, r.raw)
	}
	h, _ := r.body["host"].(map[string]any)
	if h["port"].(float64) != 3389 || h["has_password"] != true {
		t.Fatalf("新增结果不符: %s", r.raw)
	}
	if strings.Contains(string(r.raw), "p4") && strings.Contains(string(r.raw), `"password"`) {
		t.Fatalf("响应不应包含密码明文: %s", r.raw)
	}

	// 非法新增：SSH 缺登录用户
	if r := e.call(t, adm, "POST", "/api/hosts", map[string]any{"id": "h5", "proto": "ssh", "addr": "192.0.2.41"}); r.code != 400 {
		t.Fatalf("缺用户名的 SSH 应失败: %d %s", r.code, r.raw)
	}
	if r := e.call(t, adm, "POST", "/api/hosts", map[string]any{"id": "h4", "addr": "192.0.2.42", "user": "u"}); r.code != 400 {
		t.Fatalf("重复 id 应失败: %d %s", r.code, r.raw)
	}

	// 修改：密码留空表示不改
	r = e.call(t, adm, "PUT", "/api/hosts/h4", map[string]any{"name": "新机2", "port": 3390, "password": ""})
	if r.code != 200 {
		t.Fatalf("修改主机失败: %d %s", r.code, r.raw)
	}
	h, _ = r.body["host"].(map[string]any)
	if h["name"] != "新机2" || h["port"].(float64) != 3390 || h["has_password"] != true {
		t.Fatalf("修改结果不符: %s", r.raw)
	}

	// 删除
	if r := e.call(t, adm, "DELETE", "/api/hosts/h4", nil); r.code != 200 {
		t.Fatalf("删除主机失败: %d %s", r.code, r.raw)
	}
	if r := e.call(t, adm, "DELETE", "/api/hosts/h4", nil); r.code != 404 {
		t.Fatalf("重复删除应 404，实际 %d", r.code)
	}
	r = e.call(t, adm, "GET", "/api/hosts", nil)
	if hosts, _ := r.body["hosts"].([]any); len(hosts) != 3 {
		t.Fatalf("删除后应剩 3 台主机: %s", r.raw)
	}
}

func TestUserAdminOperations(t *testing.T) {
	e := newEnv(t)
	adm := newClient(t)
	if r := e.login(t, adm, "admin", "admin-pass-1"); r.code != 200 {
		t.Fatalf("登录失败: %d", r.code)
	}
	if r := e.call(t, adm, "POST", "/api/users", map[string]any{
		"user": "view1", "password": "view-pass-01", "role": "viewer", "hosts": []string{"h1"},
	}); r.code != 200 {
		t.Fatalf("创建 viewer 失败: %d %s", r.code, r.raw)
	}

	// viewer 登录并持有会话
	view := newClient(t)
	if r := e.login(t, view, "view1", "view-pass-01"); r.code != 200 {
		t.Fatalf("viewer 登录失败: %d", r.code)
	}
	if r := e.call(t, view, "GET", "/api/session", nil); r.code != 200 {
		t.Fatalf("viewer 会话应有效: %d", r.code)
	}

	// 管理员重置密码 → 旧会话立即失效
	if r := e.call(t, adm, "PUT", "/api/users/view1", map[string]any{"password": "view-pass-02"}); r.code != 200 {
		t.Fatalf("重置密码失败: %d %s", r.code, r.raw)
	}
	if r := e.call(t, view, "GET", "/api/session", nil); r.code != http.StatusUnauthorized {
		t.Fatalf("改密后旧会话应失效，实际 %d", r.code)
	}
	if r := e.login(t, newClient(t), "view1", "view-pass-02"); r.code != 200 {
		t.Fatalf("新密码应可登录: %d %s", r.code, r.raw)
	}

	// 停用后不能登录
	if r := e.call(t, adm, "PUT", "/api/users/view1", map[string]any{"disabled": true}); r.code != 200 {
		t.Fatalf("停用失败: %d %s", r.code, r.raw)
	}
	if r := e.login(t, newClient(t), "view1", "view-pass-02"); r.code != http.StatusUnauthorized {
		t.Fatalf("停用账号不应能登录: %d %s", r.code, r.raw)
	}

	// 管理员不能删除/停用/降级自己
	if r := e.call(t, adm, "DELETE", "/api/users/admin", nil); r.code != 400 {
		t.Fatalf("删除自己应 400，实际 %d", r.code)
	}
	if r := e.call(t, adm, "PUT", "/api/users/admin", map[string]any{"disabled": true}); r.code != 400 {
		t.Fatalf("停用自己应 400，实际 %d", r.code)
	}
	if r := e.call(t, adm, "PUT", "/api/users/admin", map[string]any{"role": "operator"}); r.code != 400 {
		t.Fatalf("降级自己应 400，实际 %d", r.code)
	}

	// 删除用户
	if r := e.call(t, adm, "DELETE", "/api/users/view1", nil); r.code != 200 {
		t.Fatalf("删除用户失败: %d %s", r.code, r.raw)
	}
	r := e.call(t, adm, "GET", "/api/users", nil)
	if list, _ := r.body["users"].([]any); len(list) != 1 {
		t.Fatalf("删除后应只剩 admin: %s", r.raw)
	}

	// 注销后会话失效
	if r := e.call(t, adm, "POST", "/api/logout", nil); r.code != 200 {
		t.Fatalf("注销失败: %d", r.code)
	}
	if r := e.call(t, adm, "GET", "/api/session", nil); r.code != http.StatusUnauthorized {
		t.Fatalf("注销后会话应失效，实际 %d", r.code)
	}
}

func TestStaticAssets(t *testing.T) {
	e := newEnv(t)
	c := newClient(t)

	r := e.call(t, c, "GET", "/", nil)
	if r.code != 200 || !strings.Contains(string(r.raw), "webterm-test") {
		t.Fatalf("首页异常: %d %s", r.code, r.raw)
	}
	if ct := r.hdr.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("首页 Content-Type 不符: %q", ct)
	}

	// .js 必须显式返回 JavaScript MIME，否则浏览器会拒绝加载 ES 模块（Windows 注册表常映射成 text/plain）
	r = e.call(t, c, "GET", "/app.js", nil)
	if r.code != 200 || !strings.Contains(r.hdr.Get("Content-Type"), "text/javascript") {
		t.Fatalf("/app.js Content-Type 不符: %d %q", r.code, r.hdr.Get("Content-Type"))
	}

	// 未定义的 API 路径不能落进静态文件服务
	if r := e.call(t, c, "GET", "/api/nope", nil); r.code != 404 {
		t.Fatalf("未知 API 应 404，实际 %d", r.code)
	}
	// 静态目录穿越
	if r := e.call(t, c, "GET", "/../hosts.json", nil); r.code == 200 && strings.Contains(string(r.raw), "rdp-pw") {
		t.Fatalf("静态服务泄露了清单文件: %s", r.raw)
	}
}