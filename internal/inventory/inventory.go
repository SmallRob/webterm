// Package inventory 维护受管主机清单（hosts.json），支持协议类型与持久化增删改。
//
// 清单里的密码/私钥只在本进程内使用，任何 HTTP 响应都不下发（只给 has_password / has_key 标记）。
package inventory

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// 支持的连接协议。
const (
	ProtoSSH = "ssh"
	ProtoRDP = "rdp"
	ProtoVNC = "vnc"
)

// ErrNotFound 主机不存在。
var ErrNotFound = errors.New("主机不存在")

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// ValidProto 判断协议名是否受支持。
func ValidProto(p string) bool {
	return p == ProtoSSH || p == ProtoRDP || p == ProtoVNC
}

// DefaultPort 返回协议默认端口。
func DefaultPort(proto string) int {
	switch proto {
	case ProtoRDP:
		return 3389
	case ProtoVNC:
		return 5900
	}
	return 22
}

// Host 是一台受管主机。
type Host struct {
	ID         string   `json:"id"`
	Name       string   `json:"name,omitempty"`
	Proto      string   `json:"proto,omitempty"` // ssh（默认）| rdp | vnc
	Addr       string   `json:"addr"`
	Port       int      `json:"port"`
	User       string   `json:"user,omitempty"`
	Password   string   `json:"password,omitempty"`
	PrivateKey string   `json:"private_key,omitempty"`
	Passphrase string   `json:"passphrase,omitempty"`
	Domain     string   `json:"domain,omitempty"` // RDP 登录域（可选）
	Env        string   `json:"env,omitempty"`
	Tags       []string `json:"tags,omitempty"`
}

// View 是下发给前端的脱敏视图。
type View struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Proto       string   `json:"proto"`
	Addr        string   `json:"addr"`
	Port        int      `json:"port"`
	User        string   `json:"user,omitempty"`
	Domain      string   `json:"domain,omitempty"`
	Env         string   `json:"env,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	HasPassword bool     `json:"has_password"`
	HasKey      bool     `json:"has_key"`
}

// View 生成单台主机的脱敏视图。
func (h *Host) View() View {
	return View{
		ID: h.ID, Name: h.Name, Proto: h.Proto, Addr: h.Addr, Port: h.Port,
		User: h.User, Domain: h.Domain, Env: h.Env, Tags: h.Tags,
		HasPassword: h.Password != "", HasKey: h.PrivateKey != "",
	}
}

// UpdateInput 修改主机的入参；nil 字段不改，密码类字段为空串同样视为不改（避免前端回填明文）。
type UpdateInput struct {
	Name       *string   `json:"name"`
	Proto      *string   `json:"proto"`
	Addr       *string   `json:"addr"`
	Port       *int      `json:"port"`
	User       *string   `json:"user"`
	Password   *string   `json:"password"`
	PrivateKey *string   `json:"private_key"`
	Passphrase *string   `json:"passphrase"`
	Domain     *string   `json:"domain"`
	Env        *string   `json:"env"`
	Tags       *[]string `json:"tags"`
}

// Store 是线程安全的主机索引，变更即落盘。
type Store struct {
	mu    sync.RWMutex
	path  string
	byID  map[string]*Host
	order []string
}

// Load 读取主机清单文件。
func Load(path string) (*Store, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取主机清单失败: %w", err)
	}
	var list []*Host
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("解析主机清单失败: %w", err)
	}
	s := &Store{path: path, byID: make(map[string]*Host, len(list))}
	for _, h := range list {
		if h == nil {
			continue
		}
		h.ID = strings.TrimSpace(h.ID)
		if h.ID == "" {
			return nil, fmt.Errorf("主机清单存在缺少 id 的条目")
		}
		if _, dup := s.byID[h.ID]; dup {
			return nil, fmt.Errorf("主机清单 id 重复: %s", h.ID)
		}
		if err := normalize(h); err != nil {
			return nil, fmt.Errorf("主机 %s 配置不合法: %w", h.ID, err)
		}
		s.byID[h.ID] = h
		s.order = append(s.order, h.ID)
	}
	return s, nil
}

// normalize 规范化字段并校验；h.ID 需调用方已设置。
func normalize(h *Host) error {
	if !idRe.MatchString(h.ID) {
		return errors.New("id 须为小写字母/数字开头，1-32 位小写字母、数字、_ 或 -")
	}
	h.Proto = strings.ToLower(strings.TrimSpace(h.Proto))
	if h.Proto == "" {
		h.Proto = ProtoSSH
	}
	if !ValidProto(h.Proto) {
		return fmt.Errorf("不支持的协议 %q（可选 ssh / rdp / vnc）", h.Proto)
	}
	h.Addr = strings.TrimSpace(h.Addr)
	if h.Addr == "" {
		return errors.New("addr 不能为空")
	}
	if strings.ContainsAny(h.Addr, " \t\r\n") {
		return errors.New("addr 不能包含空白字符")
	}
	if h.Port == 0 {
		h.Port = DefaultPort(h.Proto)
	}
	if h.Port < 1 || h.Port > 65535 {
		return errors.New("port 须在 1-65535 之间")
	}
	h.Name = strings.TrimSpace(h.Name)
	if h.Name == "" {
		h.Name = h.ID
	}
	h.User = strings.TrimSpace(h.User)
	if h.Proto == ProtoSSH && h.User == "" {
		return errors.New("SSH 主机必须填写登录用户")
	}
	h.Domain = strings.TrimSpace(h.Domain)
	h.Env = strings.TrimSpace(h.Env)
	tags := make([]string, 0, len(h.Tags))
	seen := map[string]bool{}
	for _, tg := range h.Tags {
		tg = strings.TrimSpace(tg)
		if tg == "" || seen[tg] {
			continue
		}
		seen[tg] = true
		tags = append(tags, tg)
	}
	if len(tags) == 0 {
		h.Tags = nil
	} else {
		h.Tags = tags
	}
	return nil
}

// saveLocked 原子落盘（0600，含主机凭据），调用方需持有写锁。
func (s *Store) saveLocked() error {
	out := make([]*Host, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, s.byID[id])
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
	tmp, err := os.CreateTemp(dir, ".hosts-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, s.path)
}

// Get 按 id 取主机（返回副本，避免外部改动内部状态）。
func (s *Store) Get(id string) (*Host, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	h, ok := s.byID[id]
	if !ok {
		return nil, false
	}
	cp := *h
	return &cp, true
}

// Views 返回全部主机的脱敏视图，按清单顺序。
func (s *Store) Views() []View {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]View, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, s.byID[id].View())
	}
	return out
}

// Add 新增主机并落盘。
func (s *Store) Add(h *Host) (*Host, error) {
	next := *h
	next.ID = strings.ToLower(strings.TrimSpace(next.ID))
	if err := normalize(&next); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.byID[next.ID]; dup {
		return nil, fmt.Errorf("主机 id %s 已存在", next.ID)
	}
	s.byID[next.ID] = &next
	s.order = append(s.order, next.ID)
	if err := s.saveLocked(); err != nil {
		delete(s.byID, next.ID)
		s.order = s.order[:len(s.order)-1]
		return nil, err
	}
	cp := next
	return &cp, nil
}

// Update 修改已有主机并落盘。
func (s *Store) Update(id string, in UpdateInput) (*Host, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.byID[id]
	if !ok {
		return nil, ErrNotFound
	}
	next := *cur
	next.Tags = append([]string(nil), cur.Tags...)
	if in.Name != nil {
		next.Name = *in.Name
	}
	if in.Proto != nil {
		next.Proto = *in.Proto
	}
	if in.Addr != nil {
		next.Addr = *in.Addr
	}
	if in.Port != nil {
		next.Port = *in.Port
	} else if cur.Port == DefaultPort(cur.Proto) && next.Proto != cur.Proto {
		// 改协议且原端口仍是旧协议默认端口时，跟着换成新协议默认端口
		next.Port = 0
	}
	if in.User != nil {
		next.User = *in.User
	}
	// 凭据类字段：空串表示保持原值
	if in.Password != nil && *in.Password != "" {
		next.Password = *in.Password
	}
	if in.PrivateKey != nil && *in.PrivateKey != "" {
		next.PrivateKey = *in.PrivateKey
	}
	if in.Passphrase != nil && *in.Passphrase != "" {
		next.Passphrase = *in.Passphrase
	}
	if in.Domain != nil {
		next.Domain = *in.Domain
	}
	if in.Env != nil {
		next.Env = *in.Env
	}
	if in.Tags != nil {
		next.Tags = *in.Tags
	}
	if err := normalize(&next); err != nil {
		return nil, err
	}
	s.byID[id] = &next
	if err := s.saveLocked(); err != nil {
		s.byID[id] = cur
		return nil, err
	}
	cp := next
	return &cp, nil
}

// Remove 删除主机并落盘。
func (s *Store) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.byID[id]
	if !ok {
		return ErrNotFound
	}
	idx := -1
	for i, oid := range s.order {
		if oid == id {
			idx = i
			break
		}
	}
	delete(s.byID, id)
	if idx >= 0 {
		s.order = append(s.order[:idx], s.order[idx+1:]...)
	}
	if err := s.saveLocked(); err != nil {
		s.byID[id] = cur
		if idx >= 0 {
			s.order = append(s.order, "")
			copy(s.order[idx+1:], s.order[idx:])
			s.order[idx] = id
		}
		return err
	}
	return nil
}