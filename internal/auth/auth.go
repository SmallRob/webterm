// Package auth 提供多用户会话认证、角色/主机授权判断、登录失败锁定与密码哈希工具。
//
// 与常见网关的差异：会话 token 只存在内存（进程重启即全部失效），
// 不做 JWT；token 随机 32 字节，Cookie 为 HttpOnly + SameSite=Lax。
package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// CookieName 是会话 Cookie 名。
const CookieName = "wt_session"

// ErrLocked 连续失败次数过多，暂时锁定。
var ErrLocked = errors.New("失败次数过多，已临时锁定该来源")

// dummyHash 用于账号不存在时仍然做一次 bcrypt 比较，避免按响应时间枚举账号。
var dummyHash []byte

func init() {
	h, _ := bcrypt.GenerateFromPassword([]byte("webterm-timing-equalizer"), bcrypt.DefaultCost)
	dummyHash = h
}

// Identity 是请求上下文里的登录身份。角色与授权主机每次请求都从用户库现取，
// 管理员改完授权后无需重新登录即生效。
type Identity struct {
	Name    string   `json:"user"`
	Display string   `json:"display,omitempty"`
	Role    Role     `json:"role"`
	Hosts   []string `json:"hosts"`
}

// IsAdmin 是否为管理员。
func (i Identity) IsAdmin() bool { return i.Role == RoleAdmin }

// CanOperate 是否可以建立终端/桌面会话与写文件（admin 与 operator）。
func (i Identity) CanOperate() bool { return i.Role == RoleAdmin || i.Role == RoleOperator }

// CanHost 判断是否有权访问某台主机。管理员不受限制。
func (i Identity) CanHost(hostID string) bool {
	if i.Role == RoleAdmin {
		return true
	}
	for _, h := range i.Hosts {
		if h == "*" || h == hostID {
			return true
		}
	}
	return false
}

func identityOf(u *User) Identity {
	hosts := append([]string(nil), u.Hosts...)
	if hosts == nil {
		hosts = []string{}
	}
	return Identity{Name: u.Name, Display: u.Display, Role: u.Role, Hosts: hosts}
}

type session struct {
	user    string
	expires time.Time
}

type failState struct {
	count int
	until time.Time
}

type ctxKey struct{}

// WithIdentity 把登录身份放进请求上下文。
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// FromContext 从请求上下文取登录身份（由鉴权中间件写入）。
func FromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(ctxKey{}).(Identity)
	return id, ok
}

// Manager 管理会话与失败计数。
type Manager struct {
	mu       sync.Mutex
	store    *Store
	ttl      time.Duration
	maxFail  int
	lockFor  time.Duration
	sessions map[string]*session
	fails    map[string]*failState
}

// NewManager 构造会话管理器。
func NewManager(store *Store, ttl time.Duration, maxFail int, lockFor time.Duration) *Manager {
	return &Manager{
		store:    store,
		ttl:      ttl,
		maxFail:  maxFail,
		lockFor:  lockFor,
		sessions: make(map[string]*session),
		fails:    make(map[string]*failState),
	}
}

// HashPassword 生成 bcrypt 哈希，供 `-hash` 子命令使用。
func HashPassword(pw string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	return string(b), err
}

// Login 校验凭据并返回登录身份与新会话 token。
func (m *Manager) Login(ip, user, pw string) (Identity, string, time.Time, error) {
	m.mu.Lock()
	if f, ok := m.fails[ip]; ok && f.until.After(time.Now()) {
		left := time.Until(f.until).Round(time.Second)
		m.mu.Unlock()
		return Identity{}, "", time.Time{}, errors.New(ErrLocked.Error() + "，剩余 " + left.String())
	}
	m.mu.Unlock()

	u, err := m.store.Authenticate(user, pw)
	if err != nil {
		if !errors.Is(err, ErrDisabled) {
			m.noteFail(ip)
		}
		return Identity{}, "", time.Time{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.fails, ip)
	tok, err := newToken()
	if err != nil {
		return Identity{}, "", time.Time{}, err
	}
	exp := time.Now().Add(m.ttl)
	m.sessions[tok] = &session{user: u.Name, expires: exp}
	return identityOf(u), tok, exp, nil
}

func (m *Manager) noteFail(ip string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.fails[ip]
	if f == nil {
		f = &failState{}
		m.fails[ip] = f
	}
	f.count++
	if f.count >= m.maxFail {
		f.until = time.Now().Add(m.lockFor)
		f.count = 0
	}
}

// Get 校验 token 并顺延有效期；账号被删除或停用时会话立即失效。
func (m *Manager) Get(tok string) (Identity, bool) {
	if tok == "" {
		return Identity{}, false
	}
	m.mu.Lock()
	s, ok := m.sessions[tok]
	if !ok {
		m.mu.Unlock()
		return Identity{}, false
	}
	if time.Now().After(s.expires) {
		delete(m.sessions, tok)
		m.mu.Unlock()
		return Identity{}, false
	}
	s.expires = time.Now().Add(m.ttl)
	user := s.user
	m.mu.Unlock()

	u, ok := m.store.Get(user)
	if !ok || u.Disabled {
		m.mu.Lock()
		delete(m.sessions, tok)
		m.mu.Unlock()
		return Identity{}, false
	}
	return identityOf(u), true
}

// Drop 注销 token。
func (m *Manager) Drop(tok string) {
	m.mu.Lock()
	delete(m.sessions, tok)
	m.mu.Unlock()
}

// DropUser 踢掉某个账号的全部会话（改密、停用、删除后调用）。
func (m *Manager) DropUser(name string) {
	m.mu.Lock()
	for tok, s := range m.sessions {
		if s.user == name {
			delete(m.sessions, tok)
		}
	}
	m.mu.Unlock()
}

// TTL 返回会话有效期。
func (m *Manager) TTL() time.Duration { return m.ttl }

// SetCookie 下发会话 Cookie。
func (m *Manager) SetCookie(w http.ResponseWriter, tok string, exp time.Time, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		Expires:  exp,
	})
}

// ClearCookie 清除会话 Cookie。
func (m *Manager) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: "", Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
}

// Token 从请求里取会话 token。
func Token(r *http.Request) string {
	if c, err := r.Cookie(CookieName); err == nil {
		return c.Value
	}
	return ""
}

// ClientIP 取来源地址（用于失败计数，不长期留存）。
func ClientIP(r *http.Request) string {
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		return strings.TrimSpace(strings.Split(v, ",")[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}