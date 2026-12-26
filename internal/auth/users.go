// 用户库：多账号、角色与按主机授权，持久化到 users.json（0600）。
//
// 角色权限从高到低：
//
//	admin    全部主机、终端/桌面/文件、审计，以及用户与主机清单管理
//	operator 被授权主机的终端/桌面、文件读写，可看审计
//	viewer   只读：被授权主机的资源状态、文件浏览/下载，不能建立会话、不能写
package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Role 是账号角色。
type Role string

const (
	// RoleAdmin 管理员。
	RoleAdmin Role = "admin"
	// RoleOperator 运维。
	RoleOperator Role = "operator"
	// RoleViewer 只读。
	RoleViewer Role = "viewer"
)

// MinPasswordLen 新密码最小长度。
const MinPasswordLen = 8

// maxPasswordLen bcrypt 只取前 72 字节，超长直接拒绝而不是静默截断。
const maxPasswordLen = 72

var (
	// ErrBadCredential 用户名或密码错误（对外不区分两者，避免账号枚举）。
	ErrBadCredential = errors.New("账号或密码错误")
	// ErrDisabled 账号被停用。
	ErrDisabled = errors.New("账号已停用，请联系管理员")
)

// userNameRe 用户名：小写字母开头，2-32 位，小写字母/数字/_-.。
var userNameRe = regexp.MustCompile(`^[a-z][a-z0-9_.-]{1,31}$`)

// ParseRole 解析角色名。
func ParseRole(s string) (Role, bool) {
	switch Role(strings.ToLower(strings.TrimSpace(s))) {
	case RoleAdmin:
		return RoleAdmin, true
	case RoleOperator:
		return RoleOperator, true
	case RoleViewer:
		return RoleViewer, true
	}
	return "", false
}

// Label 返回角色的中文名。
func (r Role) Label() string {
	switch r {
	case RoleAdmin:
		return "管理员"
	case RoleOperator:
		return "运维"
	case RoleViewer:
		return "只读"
	}
	return string(r)
}

// User 是一个账号（含密码哈希，只在服务端使用）。
type User struct {
	Name      string   `json:"user"`
	Display   string   `json:"display,omitempty"`
	PassHash  string   `json:"password_hash"`
	Role      Role     `json:"role"`
	Hosts     []string `json:"hosts,omitempty"` // ["*"] = 全部主机；空 = 无授权
	Disabled  bool     `json:"disabled,omitempty"`
	CreatedAt string   `json:"created_at,omitempty"`
	UpdatedAt string   `json:"updated_at,omitempty"`
}

// UserView 是下发给管理端的脱敏视图（不含密码哈希）。
type UserView struct {
	Name      string   `json:"user"`
	Display   string   `json:"display,omitempty"`
	Role      Role     `json:"role"`
	Hosts     []string `json:"hosts"`
	Disabled  bool     `json:"disabled"`
	CreatedAt string   `json:"created_at,omitempty"`
	UpdatedAt string   `json:"updated_at,omitempty"`
}

// CreateInput 新建账号入参。
type CreateInput struct {
	Name     string   `json:"user"`
	Display  string   `json:"display"`
	Password string   `json:"password"`
	Role     string   `json:"role"`
	Hosts    []string `json:"hosts"`
}

// UpdateInput 修改账号入参；nil 字段表示不改。Password 为空串同样视为不改。
type UpdateInput struct {
	Display  *string   `json:"display"`
	Password *string   `json:"password"`
	Role     *string   `json:"role"`
	Hosts    *[]string `json:"hosts"`
	Disabled *bool     `json:"disabled"`
}

// Store 是并发安全的用户库，每次变更都落盘。
type Store struct {
	mu    sync.RWMutex
	path  string
	users map[string]*User
	order []string
}

// LoadUsers 读取用户文件；文件不存在返回空库（首次启动由 SeedAdmin 创建）。
func LoadUsers(path string) (*Store, error) {
	s := &Store{path: path, users: make(map[string]*User)}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("读取用户文件失败: %w", err)
	}
	var list []*User
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("解析用户文件失败: %w", err)
	}
	for _, u := range list {
		if u == nil {
			continue
		}
		u.Name = strings.ToLower(strings.TrimSpace(u.Name))
		if !userNameRe.MatchString(u.Name) {
			return nil, fmt.Errorf("用户文件存在非法用户名: %q", u.Name)
		}
		if _, dup := s.users[u.Name]; dup {
			return nil, fmt.Errorf("用户文件用户名重复: %s", u.Name)
		}
		if _, ok := ParseRole(string(u.Role)); !ok {
			return nil, fmt.Errorf("用户 %s 的角色非法: %q", u.Name, u.Role)
		}
		if !strings.HasPrefix(u.PassHash, "$2") {
			return nil, fmt.Errorf("用户 %s 的密码哈希非法", u.Name)
		}
		u.Hosts = normalizeHosts(u.Hosts)
		s.users[u.Name] = u
		s.order = append(s.order, u.Name)
	}
	return s, nil
}

// normalizeHosts 去空、去重；出现 "*" 时规整为仅 ["*"]。
func normalizeHosts(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, h := range in {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if h == "*" {
			return []string{"*"}
		}
		if seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// saveLocked 以 临时文件 + rename 原子落盘，调用方需持有写锁。
func (s *Store) saveLocked() error {
	out := make([]*User, 0, len(s.order))
	for _, n := range s.order {
		out = append(out, s.users[n])
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".users-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // rename 成功后 Remove 失败无影响
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, s.path)
}

// Count 返回账号数量。
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.order)
}

// Get 按用户名取账号副本（调用方负责处理 Disabled）。
func (s *Store) Get(name string) (*User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[name]
	if !ok {
		return nil, false
	}
	cp := *u
	return &cp, true
}

// List 返回全部账号的脱敏视图，按创建顺序。
func (s *Store) List() []UserView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]UserView, 0, len(s.order))
	for _, n := range s.order {
		u := s.users[n]
		hosts := append([]string(nil), u.Hosts...)
		if hosts == nil {
			hosts = []string{}
		}
		out = append(out, UserView{
			Name: u.Name, Display: u.Display, Role: u.Role, Hosts: hosts,
			Disabled: u.Disabled, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
		})
	}
	return out
}

// SeedAdmin 在空用户库里写入首个管理员（密码哈希来自 config.json 的 admin 段）。
func (s *Store) SeedAdmin(name, hash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.order) > 0 {
		return nil
	}
	name = strings.ToLower(strings.TrimSpace(name))
	if !userNameRe.MatchString(name) {
		return fmt.Errorf("管理员用户名 %q 不合法（小写字母开头，2-32 位小写字母/数字/_-.）", name)
	}
	if !strings.HasPrefix(hash, "$2") {
		return errors.New("管理员密码哈希非法，用 `webterm -hash 密码` 生成")
	}
	now := time.Now().Format(time.RFC3339)
	s.users[name] = &User{
		Name: name, Display: "管理员", PassHash: hash, Role: RoleAdmin,
		Hosts: []string{"*"}, CreatedAt: now, UpdatedAt: now,
	}
	s.order = append(s.order, name)
	return s.saveLocked()
}

// Authenticate 校验密码。无论账号是否存在都会做一次 bcrypt 比较，避免按耗时枚举账号。
func (s *Store) Authenticate(name, pw string) (*User, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	s.mu.RLock()
	u := s.users[name]
	var cp User
	if u != nil {
		cp = *u
	}
	s.mu.RUnlock()

	hash := dummyHash
	if u != nil {
		hash = []byte(cp.PassHash)
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(pw)) != nil || u == nil {
		return nil, ErrBadCredential
	}
	if cp.Disabled {
		return nil, ErrDisabled
	}
	return &cp, nil
}

// Create 新建账号。
func (s *Store) Create(in CreateInput) (*User, error) {
	name := strings.ToLower(strings.TrimSpace(in.Name))
	if !userNameRe.MatchString(name) {
		return nil, errors.New("用户名须以小写字母开头，2-32 位，只能包含小写字母、数字与 _ - .")
	}
	role, ok := ParseRole(in.Role)
	if !ok {
		return nil, errors.New("角色只能是 admin / operator / viewer")
	}
	if err := checkPassword(in.Password); err != nil {
		return nil, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	hosts := normalizeHosts(in.Hosts)
	if role == RoleAdmin {
		hosts = []string{"*"}
	}
	now := time.Now().Format(time.RFC3339)
	u := &User{
		Name: name, Display: strings.TrimSpace(in.Display), PassHash: string(hash),
		Role: role, Hosts: hosts, CreatedAt: now, UpdatedAt: now,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.users[name]; dup {
		return nil, fmt.Errorf("用户 %s 已存在", name)
	}
	s.users[name] = u
	s.order = append(s.order, name)
	if err := s.saveLocked(); err != nil {
		delete(s.users, name)
		s.order = s.order[:len(s.order)-1]
		return nil, err
	}
	cp := *u
	return &cp, nil
}

// Update 修改账号。返回的 changedPassword 表示密码被重置（调用方应踢掉该账号的会话）。
func (s *Store) Update(name string, in UpdateInput) (u *User, passwordChanged bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.users[name]
	if !ok {
		return nil, false, fmt.Errorf("用户 %s 不存在", name)
	}
	next := *cur
	next.Hosts = append([]string(nil), cur.Hosts...)

	if in.Display != nil {
		next.Display = strings.TrimSpace(*in.Display)
	}
	if in.Role != nil {
		role, ok := ParseRole(*in.Role)
		if !ok {
			return nil, false, errors.New("角色只能是 admin / operator / viewer")
		}
		next.Role = role
	}
	if in.Hosts != nil {
		next.Hosts = normalizeHosts(*in.Hosts)
	}
	if next.Role == RoleAdmin {
		next.Hosts = []string{"*"}
	}
	if in.Disabled != nil {
		next.Disabled = *in.Disabled
	}
	if in.Password != nil && *in.Password != "" {
		if err := checkPassword(*in.Password); err != nil {
			return nil, false, err
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(*in.Password), bcrypt.DefaultCost)
		if err != nil {
			return nil, false, err
		}
		next.PassHash = string(hash)
		passwordChanged = true
	}

	// 不能把最后一个可用的管理员降级或停用，否则系统会被锁死。
	if cur.Role == RoleAdmin && !cur.Disabled && (next.Role != RoleAdmin || next.Disabled) {
		if s.activeAdminsLocked() <= 1 {
			return nil, false, errors.New("至少保留一个可用的管理员")
		}
	}

	next.UpdatedAt = time.Now().Format(time.RFC3339)
	s.users[name] = &next
	if err := s.saveLocked(); err != nil {
		s.users[name] = cur
		return nil, false, err
	}
	cp := next
	return &cp, passwordChanged, nil
}

// Delete 删除账号。
func (s *Store) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[name]
	if !ok {
		return fmt.Errorf("用户 %s 不存在", name)
	}
	if u.Role == RoleAdmin && !u.Disabled && s.activeAdminsLocked() <= 1 {
		return errors.New("至少保留一个可用的管理员")
	}
	idx := -1
	for i, n := range s.order {
		if n == name {
			idx = i
			break
		}
	}
	delete(s.users, name)
	if idx >= 0 {
		s.order = append(s.order[:idx], s.order[idx+1:]...)
	}
	if err := s.saveLocked(); err != nil {
		s.users[name] = u
		if idx >= 0 {
			s.order = append(s.order, "")
			copy(s.order[idx+1:], s.order[idx:])
			s.order[idx] = name
		}
		return err
	}
	return nil
}

// ResetPassword 重置已有账号密码（同时解除停用）；账号不存在时创建新账号。
// 供 `webterm -reset <user> -pw <pass> [-role admin]` 命令行使用。
func (s *Store) ResetPassword(name, pw, role string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	if !userNameRe.MatchString(name) {
		return errors.New("用户名须以小写字母开头，2-32 位，只能包含小写字母、数字与 _ - .")
	}
	if err := checkPassword(pw); err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Format(time.RFC3339)
	if u, ok := s.users[name]; ok {
		u.PassHash = string(hash)
		u.Disabled = false
		u.UpdatedAt = now
		return s.saveLocked()
	}
	r := RoleAdmin
	if strings.TrimSpace(role) != "" {
		rr, ok := ParseRole(role)
		if !ok {
			return errors.New("角色只能是 admin / operator / viewer")
		}
		r = rr
	}
	hosts := normalizeHosts(nil)
	if r == RoleAdmin {
		hosts = []string{"*"}
	}
	s.users[name] = &User{
		Name: name, Display: r.Label(), PassHash: string(hash), Role: r,
		Hosts: hosts, CreatedAt: now, UpdatedAt: now,
	}
	s.order = append(s.order, name)
	if err := s.saveLocked(); err != nil {
		delete(s.users, name)
		s.order = s.order[:len(s.order)-1]
		return err
	}
	return nil
}

func (s *Store) activeAdminsLocked() int {
	n := 0
	for _, u := range s.users {
		if u.Role == RoleAdmin && !u.Disabled {
			n++
		}
	}
	return n
}

func checkPassword(pw string) error {
	if len(pw) < MinPasswordLen {
		return fmt.Errorf("密码至少 %d 位", MinPasswordLen)
	}
	if len(pw) > maxPasswordLen {
		return fmt.Errorf("密码不能超过 %d 字节", maxPasswordLen)
	}
	return nil
}