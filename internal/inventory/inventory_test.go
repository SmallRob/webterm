package inventory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hosts.json")
	if err := os.WriteFile(p, []byte("[]"), 0o600); err != nil {
		t.Fatalf("准备主机清单失败: %v", err)
	}
	s, err := Load(p)
	if err != nil {
		t.Fatalf("加载主机清单失败: %v", err)
	}
	return s, p
}

func TestAddDefaultsAndReload(t *testing.T) {
	s, p := newStore(t)

	// SSH：端口默认 22，name 默认 id
	h, err := s.Add(&Host{ID: "DT01", Addr: " 192.0.2.10 ", User: "ops", Password: "pw"})
	if err != nil {
		t.Fatalf("新增 SSH 主机失败: %v", err)
	}
	if h.ID != "dt01" || h.Proto != ProtoSSH || h.Port != 22 || h.Name != "dt01" || h.Addr != "192.0.2.10" {
		t.Fatalf("默认值不符: %+v", h)
	}

	// RDP：端口默认 3389，用户名可空，可带域
	h2, err := s.Add(&Host{ID: "win01", Proto: "rdp", Addr: "192.0.2.20", User: "Administrator", Password: "pw", Domain: "CORP"})
	if err != nil {
		t.Fatalf("新增 RDP 主机失败: %v", err)
	}
	if h2.Port != 3389 || h2.Domain != "CORP" {
		t.Fatalf("RDP 默认值不符: %+v", h2)
	}

	// VNC：端口默认 5900
	h3, err := s.Add(&Host{ID: "vnc01", Proto: "vnc", Addr: "192.0.2.30", Password: "pw"})
	if err != nil || h3.Port != 5900 {
		t.Fatalf("新增 VNC 主机失败: %v %+v", err, h3)
	}

	// 非法入参
	cases := []Host{
		{ID: "bad id", Addr: "192.0.2.1", User: "u"},             // 非法 id
		{ID: "dt01", Addr: "192.0.2.1", User: "u"},               // 重复 id
		{ID: "no-addr", User: "u"},                               // 缺地址
		{ID: "no-user", Addr: "192.0.2.1"},                       // SSH 缺用户
		{ID: "bad-proto", Proto: "telnet", Addr: "192.0.2.1"},    // 不支持协议
		{ID: "bad-port", Addr: "192.0.2.1", User: "u", Port: 70000}, // 端口越界
		{ID: "bad-addr", Addr: "192.0.2.1 x", User: "u"},         // 地址含空白
	}
	for _, c := range cases {
		if _, err := s.Add(&c); err == nil {
			t.Fatalf("应拒绝非法主机: %+v", c)
		}
	}

	// 落盘后重载一致
	s2, err := Load(p)
	if err != nil {
		t.Fatalf("重载失败: %v", err)
	}
	if len(s2.Views()) != 3 {
		t.Fatalf("重载后主机数不符: %d", len(s2.Views()))
	}
	got, ok := s2.Get("win01")
	if !ok || got.Password != "pw" || got.Proto != ProtoRDP {
		t.Fatalf("重载内容不符: %+v", got)
	}

	// 文件权限 0600（含明文凭据）
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(p)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("主机文件权限应为 0600，实际 %o", st.Mode().Perm())
		}
	}
}

func TestUpdateSemantics(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.Add(&Host{ID: "dt01", Addr: "192.0.2.10", User: "ops", Password: "secret", Tags: []string{"a"}}); err != nil {
		t.Fatalf("新增失败: %v", err)
	}

	// 密码留空 = 不改；端口/名称/标签可改
	empty := ""
	port := 2222
	name := "测试机"
	tags := []string{"a", "b", "a"}
	u, err := s.Update("dt01", UpdateInput{Password: &empty, Port: &port, Name: &name, Tags: &tags})
	if err != nil {
		t.Fatalf("更新失败: %v", err)
	}
	if u.Password != "secret" || u.Port != 2222 || u.Name != "测试机" || len(u.Tags) != 2 {
		t.Fatalf("更新结果不符: %+v", u)
	}

	// 改密码
	np := "new-secret"
	if u, err = s.Update("dt01", UpdateInput{Password: &np}); err != nil || u.Password != "new-secret" {
		t.Fatalf("改密失败: %v %+v", err, u)
	}

	// ssh → rdp：原端口是默认 22 时自动换成 3389
	if _, err := s.Add(&Host{ID: "h2", Addr: "192.0.2.11", User: "ops", Password: "x"}); err != nil {
		t.Fatalf("新增失败: %v", err)
	}
	rdp := "rdp"
	u2, err := s.Update("h2", UpdateInput{Proto: &rdp})
	if err != nil || u2.Port != 3389 || u2.Proto != ProtoRDP {
		t.Fatalf("改协议后默认端口应跟随: %v %+v", err, u2)
	}

	// 改协议但不带端口、且原端口是非默认值 → 保持原端口
	customPort := 2200
	if _, err := s.Update("h2", UpdateInput{Proto: ptrStr("ssh")}); err != nil {
		t.Fatalf("改回 ssh 失败: %v", err)
	}
	if _, err := s.Update("h2", UpdateInput{Port: &customPort}); err != nil {
		t.Fatalf("改端口失败: %v", err)
	}
	u3, err := s.Update("h2", UpdateInput{Proto: &rdp})
	if err != nil || u3.Port != 2200 {
		t.Fatalf("非默认端口不应被覆盖: %v %+v", err, u3)
	}

	// 不存在的主机
	if _, err := s.Update("nope", UpdateInput{Name: &name}); err != ErrNotFound {
		t.Fatalf("应返回 ErrNotFound，实际 %v", err)
	}

	// 删除
	if err := s.Remove("dt01"); err != nil {
		t.Fatalf("删除失败: %v", err)
	}
	if _, ok := s.Get("dt01"); ok {
		t.Fatal("删除后仍能查到")
	}
	if err := s.Remove("dt01"); err != ErrNotFound {
		t.Fatalf("重复删除应返回 ErrNotFound，实际 %v", err)
	}
}

func ptrStr(s string) *string { return &s }

// TestViewsDoNotLeakSecrets 脱敏视图不得包含密码/私钥内容。
func TestViewsDoNotLeakSecrets(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.Add(&Host{
		ID: "h1", Addr: "192.0.2.10", User: "ops",
		Password: "super-secret-password", PrivateKey: "-----BEGIN KEY-----",
	}); err != nil {
		t.Fatalf("新增失败: %v", err)
	}
	raw, _ := json.Marshal(s.Views())
	text := string(raw)
	for _, secret := range []string{"super-secret-password", "BEGIN KEY"} {
		if strings.Contains(text, secret) {
			t.Fatalf("脱敏视图泄露了凭据: %s", text)
		}
	}
	if !strings.Contains(text, `"has_password":true`) || !strings.Contains(text, `"has_key":true`) {
		t.Fatalf("脱敏视图应标记凭据是否存在: %s", text)
	}
}