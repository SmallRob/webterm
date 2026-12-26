package auth

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "users.json")
	s, err := LoadUsers(p)
	if err != nil {
		t.Fatalf("加载用户库失败: %v", err)
	}
	return s, p
}

func seeded(t *testing.T) (*Store, string) {
	t.Helper()
	s, p := newStore(t)
	hash, err := HashPassword("admin-pass-1")
	if err != nil {
		t.Fatalf("生成哈希失败: %v", err)
	}
	if err := s.SeedAdmin("admin", hash); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return s, p
}

func strPtr(s string) *string { return &s }

func TestSeedPersistAndAuthenticate(t *testing.T) {
	_, p := seeded(t)

	// 文件权限 0600、不含明文密码
	st, err := os.Stat(p)
	if err != nil {
		t.Fatalf("用户文件未落盘: %v", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("用户文件权限应为 0600，实际 %o", st.Mode().Perm())
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), "admin-pass-1") {
		t.Fatal("用户文件不应包含明文密码")
	}

	// 重载后仍可认证
	s2, err := LoadUsers(p)
	if err != nil {
		t.Fatalf("重载失败: %v", err)
	}
	u, err := s2.Authenticate("admin", "admin-pass-1")
	if err != nil {
		t.Fatalf("认证失败: %v", err)
	}
	if u.Role != RoleAdmin || len(u.Hosts) == 1 && u.Hosts[0] != "*" {
		t.Fatalf("管理员角色/授权不符: %+v", u)
	}
	if _, err := s2.Authenticate("admin", "wrong-pass"); !errors.Is(err, ErrBadCredential) {
		t.Fatalf("错误密码应返回 ErrBadCredential，实际 %v", err)
	}
	if _, err := s2.Authenticate("nobody", "whatever"); !errors.Is(err, ErrBadCredential) {
		t.Fatalf("不存在的账号应返回统一错误，实际 %v", err)
	}
}

func TestUserLifecycle(t *testing.T) {
	s, _ := seeded(t)

	u, err := s.Create(CreateInput{Name: "ops1", Display: "运维一号", Password: "ops-pass-01", Role: "operator", Hosts: []string{"h1", "h2", "h1", " "}})
	if err != nil {
		t.Fatalf("创建用户失败: %v", err)
	}
	if len(u.Hosts) != 2 || u.Hosts[0] != "h1" || u.Hosts[1] != "h2" {
		t.Fatalf("授权主机应去重去空: %v", u.Hosts)
	}

	// 非法入参
	if _, err := s.Create(CreateInput{Name: "ops2", Password: "short", Role: "operator"}); err == nil {
		t.Fatal("短密码应被拒绝")
	}
	if _, err := s.Create(CreateInput{Name: "Bad Name", Password: "good-pass-01", Role: "operator"}); err == nil {
		t.Fatal("非法用户名应被拒绝")
	}
	if _, err := s.Create(CreateInput{Name: "ops2", Password: "good-pass-01", Role: "root"}); err == nil {
		t.Fatal("非法角色应被拒绝")
	}
	if _, err := s.Create(CreateInput{Name: "ops1", Password: "good-pass-01", Role: "operator"}); err == nil {
		t.Fatal("重复用户名应被拒绝")
	}

	// 管理员自动获得全部主机授权
	adm, err := s.Create(CreateInput{Name: "admin2", Password: "admin2-pass", Role: "admin", Hosts: []string{"h1"}})
	if err != nil || len(adm.Hosts) != 1 || adm.Hosts[0] != "*" {
		t.Fatalf("管理员应自动获得 * 授权: %v %+v", err, adm)
	}

	// 改密
	_, pwChanged, err := s.Update("ops1", UpdateInput{Password: strPtr("ops-pass-02")})
	if err != nil || !pwChanged {
		t.Fatalf("改密失败: %v changed=%v", err, pwChanged)
	}
	if _, err := s.Authenticate("ops1", "ops-pass-01"); err == nil {
		t.Fatal("旧密码不应再通过")
	}
	if _, err := s.Authenticate("ops1", "ops-pass-02"); err != nil {
		t.Fatalf("新密码应通过: %v", err)
	}
	// 空密码串表示不改
	if _, changed, err := s.Update("ops1", UpdateInput{Password: strPtr("")}); err != nil || changed {
		t.Fatalf("空密码不应触发改密: %v changed=%v", err, changed)
	}

	// 授权改成 *
	if _, _, err := s.Update("ops1", UpdateInput{Hosts: &[]string{"*"}}); err != nil {
		t.Fatalf("改授权失败: %v", err)
	}
	if got, _ := s.Get("ops1"); len(got.Hosts) != 1 || got.Hosts[0] != "*" {
		t.Fatalf("授权应为 [*]: %v", got.Hosts)
	}

	// 停用后不能登录
	disabled := true
	if _, _, err := s.Update("ops1", UpdateInput{Disabled: &disabled}); err != nil {
		t.Fatalf("停用失败: %v", err)
	}
	if _, err := s.Authenticate("ops1", "ops-pass-02"); !errors.Is(err, ErrDisabled) {
		t.Fatalf("停用账号应返回 ErrDisabled，实际 %v", err)
	}

	// 删除
	if err := s.Delete("ops1"); err != nil {
		t.Fatalf("删除失败: %v", err)
	}
	if _, ok := s.Get("ops1"); ok {
		t.Fatal("删除后仍能查到")
	}
	if err := s.Delete("ops1"); err == nil {
		t.Fatal("重复删除应报错")
	}
}

func TestLastAdminGuard(t *testing.T) {
	s, _ := seeded(t)

	// 唯一管理员：降级 / 停用 / 删除都要拒绝
	op := "operator"
	if _, _, err := s.Update("admin", UpdateInput{Role: &op}); err == nil {
		t.Fatal("降级最后一个管理员应被拒绝")
	}
	disabled := true
	if _, _, err := s.Update("admin", UpdateInput{Disabled: &disabled}); err == nil {
		t.Fatal("停用最后一个管理员应被拒绝")
	}
	if err := s.Delete("admin"); err == nil {
		t.Fatal("删除最后一个管理员应被拒绝")
	}

	// 有第二个管理员后可以降级；再通过禁用清掉后台管理员
	if _, err := s.Create(CreateInput{Name: "admin2", Password: "admin2-pass", Role: "admin"}); err != nil {
		t.Fatalf("创建第二管理员失败: %v", err)
	}
	if _, _, err := s.Update("admin", UpdateInput{Role: &op}); err != nil {
		t.Fatalf("有备用管理员时应允许降级: %v", err)
	}
	if _, _, err := s.Update("admin2", UpdateInput{Disabled: &disabled}); err == nil {
		t.Fatal("停用最后一个可用管理员应被拒绝")
	}
}

func TestResetPassword(t *testing.T) {
	s, p := newStore(t)

	// 空库：创建管理员
	if err := s.ResetPassword("root1", "reset-pass-01", "admin"); err != nil {
		t.Fatalf("-reset 创建失败: %v", err)
	}
	u, err := s.Authenticate("root1", "reset-pass-01")
	if err != nil || u.Role != RoleAdmin {
		t.Fatalf("新建用户应可登录且为管理员: %v %+v", err, u)
	}

	// 已有用户：只改密码并解除停用，角色保持不变
	s.mu.Lock()
	s.users["root1"].Disabled = true
	s.mu.Unlock()
	if err := s.ResetPassword("root1", "reset-pass-02", "viewer"); err != nil {
		t.Fatalf("-reset 改密失败: %v", err)
	}
	u, err = s.Authenticate("root1", "reset-pass-02")
	if err != nil {
		t.Fatalf("重置后应可登录: %v", err)
	}
	if u.Role != RoleAdmin {
		t.Fatalf("重置已有用户不应改角色，实际 %s", u.Role)
	}

	// 落盘可重载
	s2, err := LoadUsers(p)
	if err != nil {
		t.Fatalf("重载失败: %v", err)
	}
	if _, err := s2.Authenticate("root1", "reset-pass-02"); err != nil {
		t.Fatalf("重载后认证失败: %v", err)
	}
}

func TestManagerSessionsAndPermissions(t *testing.T) {
	s, _ := seeded(t)
	m := NewManager(s, time.Hour, 3, time.Minute)

	ident, tok, _, err := m.Login("10.0.0.1", "admin", "admin-pass-1")
	if err != nil {
		t.Fatalf("登录失败: %v", err)
	}
	if !ident.IsAdmin() || !ident.CanHost("anything") || !ident.CanOperate() {
		t.Fatalf("管理员身份判断不符: %+v", ident)
	}
	got, ok := m.Get(tok)
	if !ok || got.Name != "admin" {
		t.Fatalf("会话校验失败: %v %+v", ok, got)
	}

	// 建一个 operator，并验证授权主机判断
	if _, err := s.Create(CreateInput{Name: "ops1", Password: "ops-pass-01", Role: "operator", Hosts: []string{"h1"}}); err != nil {
		t.Fatalf("建用户失败: %v", err)
	}
	oi, otok, _, err := m.Login("10.0.0.2", "ops1", "ops-pass-01")
	if err != nil {
		t.Fatalf("operator 登录失败: %v", err)
	}
	if !oi.CanOperate() || oi.IsAdmin() || !oi.CanHost("h1") || oi.CanHost("h2") {
		t.Fatalf("operator 权限判断不符: %+v", oi)
	}

	// 管理员改授权后，无需重新登录即生效（每次 Get 现查用户库）
	newHosts := []string{"h2"}
	if _, _, err := s.Update("ops1", UpdateInput{Hosts: &newHosts}); err != nil {
		t.Fatalf("改授权失败: %v", err)
	}
	got, ok = m.Get(otok)
	if !ok || got.CanHost("h1") || !got.CanHost("h2") {
		t.Fatalf("授权变更未即时生效: %+v", got)
	}

	// 停用账号 → 会话立即失效
	disabled := true
	if _, _, err := s.Update("ops1", UpdateInput{Disabled: &disabled}); err != nil {
		t.Fatalf("停用失败: %v", err)
	}
	if _, ok := m.Get(otok); ok {
		t.Fatal("停用后会话应失效")
	}

	// DropUser 踢下线
	m2 := NewManager(s, time.Hour, 3, time.Minute)
	_, tok2, _, err := m2.Login("10.0.0.3", "admin", "admin-pass-1")
	if err != nil {
		t.Fatalf("登录失败: %v", err)
	}
	m2.DropUser("admin")
	if _, ok := m2.Get(tok2); ok {
		t.Fatal("DropUser 后会话应失效")
	}

	// 失败锁定：连续 3 次失败后，即使密码正确也被锁
	for i := 0; i < 3; i++ {
		if _, _, _, err := m.Login("10.9.9.9", "admin", "bad-password"); err == nil {
			t.Fatal("错误密码不应通过")
		}
	}
	if _, _, _, err := m.Login("10.9.9.9", "admin", "admin-pass-1"); err == nil || !strings.Contains(err.Error(), "锁定") {
		t.Fatalf("连续失败后应被锁定，实际 %v", err)
	}
}