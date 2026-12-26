// Package auth 提供单管理员会话认证、登录失败锁定与密码哈希工具。
//
// 与常见网关的差异：会话 token 只存在内存（进程重启即全部失效），
// 不做 JWT；token 随机 32 字节，Cookie 为 HttpOnly + SameSite=Lax。
package auth

import (
	"crypto/rand"
	"crypto/subtle"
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

var (
	// ErrBadCredential 用户名或密码错误（对外不区分两者）。
	ErrBadCredential = errors.New("账号或密码错误")
	// ErrLocked 连续失败次数过多，暂时锁定。
	ErrLocked = errors.New("失败次数过多，已临时锁定该来源")
)

type session struct {
	user    string
	expires time.Time
}

type failState struct {
	count int
	until time.Time
}

// Manager 管理会话与失败计数。
type Manager struct {
	mu       sync.Mutex
	user     string
	hash     []byte
	ttl      time.Duration
	maxFail  int
	lockFor  time.Duration
	sessions map[string]*session
	fails    map[string]*failState
}

// NewManager 构造会话管理器。
func NewManager(user, bcryptHash string, ttl time.Duration, maxFail int, lockFor time.Duration) *Manager {
	return &Manager{
		user:     user,
		hash:     []byte(bcryptHash),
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

// Login 校验凭据并返回新会话 token。
func (m *Manager) Login(ip, user, pw string) (string, time.Time, error) {
	m.mu.Lock()
	if f, ok := m.fails[ip]; ok && f.until.After(time.Now()) {
		left := time.Until(f.until).Round(time.Second)
		m.mu.Unlock()
		return "", time.Time{}, errors.New(ErrLocked.Error() + "，剩余 " + left.String())
	}
	m.mu.Unlock()

	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(m.user)) == 1
	pwOK := bcrypt.CompareHashAndPassword(m.hash, []byte(pw)) == nil
	if !userOK || !pwOK {
		m.noteFail(ip)
		return "", time.Time{}, ErrBadCredential
	}

	m.mu.Lock()
	delete(m.fails, ip)
	tok, err := newToken()
	if err != nil {
		m.mu.Unlock()
		return "", time.Time{}, err
	}
	exp := time.Now().Add(m.ttl)
	m.sessions[tok] = &session{user: user, expires: exp}
	m.mu.Unlock()
	return tok, exp, nil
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

// Get 校验 token 并顺延有效期。
func (m *Manager) Get(tok string) (string, bool) {
	if tok == "" {
		return "", false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[tok]
	if !ok {
		return "", false
	}
	if time.Now().After(s.expires) {
		delete(m.sessions, tok)
		return "", false
	}
	s.expires = time.Now().Add(m.ttl)
	return s.user, true
}

// Drop 注销 token。
func (m *Manager) Drop(tok string) {
	m.mu.Lock()
	delete(m.sessions, tok)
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
		Name:     CookieName, Value: "", Path: "/", HttpOnly: true,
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

// Require 是认证中间件：未登录直接 401，不重定向（前端自己处理跳转）。
func (m *Manager) Require(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := m.Get(Token(r)); !ok {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"ok":false,"error":"未登录或会话已过期"}`))
			return
		}
		next(w, r)
	}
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
