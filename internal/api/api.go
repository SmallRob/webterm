// Package api 组装 HTTP 路由：登录会话、主机与用户管理、审计、资源状态、文件接口与三个 WebSocket 通道。
//
// 权限模型见 internal/auth：admin 管理全部，operator 操作被授权主机，viewer 只读。
// 每个受保护接口都经过 require（登录）→ 角色/主机授权检查，再进入业务 handler。
package api

import (
	"bufio"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"webterm/internal/audit"
	"webterm/internal/auth"
	"webterm/internal/config"
	"webterm/internal/desktop"
	"webterm/internal/files"
	"webterm/internal/gateway"
	"webterm/internal/inventory"
	"webterm/internal/metrics"
)

const metricsTimeout = 12 * time.Second

// Server 持有各业务依赖并暴露 Handler。
type Server struct {
	cfg   *config.Config
	hosts *inventory.Store
	users *auth.Store
	am    *auth.Manager
	alog  *audit.Log
	files *files.Handler
}

// New 构造 Server。
func New(cfg *config.Config, hosts *inventory.Store, users *auth.Store, am *auth.Manager, alog *audit.Log) *Server {
	return &Server{
		cfg: cfg, hosts: hosts, users: users, am: am, alog: alog,
		files: files.New(hosts, alog),
	}
}

// Handler 返回带访问日志的根 handler。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// 会话
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.require(s.handleLogout))
	mux.HandleFunc("GET /api/session", s.require(s.handleSession))

	// 主机清单：读取按授权过滤，增删改仅管理员
	mux.HandleFunc("GET /api/hosts", s.require(s.handleHostsList))
	mux.HandleFunc("POST /api/hosts", s.requireAdmin(s.handleHostCreate))
	mux.HandleFunc("PUT /api/hosts/{id}", s.requireAdmin(s.handleHostUpdate))
	mux.HandleFunc("DELETE /api/hosts/{id}", s.requireAdmin(s.handleHostDelete))

	// 用户管理：仅管理员
	mux.HandleFunc("GET /api/users", s.requireAdmin(s.handleUsersList))
	mux.HandleFunc("POST /api/users", s.requireAdmin(s.handleUserCreate))
	mux.HandleFunc("PUT /api/users/{name}", s.requireAdmin(s.handleUserUpdate))
	mux.HandleFunc("DELETE /api/users/{name}", s.requireAdmin(s.handleUserDelete))

	// 审计 / 资源状态 / 桌面连接凭据
	mux.HandleFunc("GET /api/audit", s.require(s.handleAudit))
	mux.HandleFunc("GET /api/metrics", s.require(s.handleMetrics))
	mux.HandleFunc("GET /api/connect-info", s.require(s.handleConnectInfo))

	// SFTP 文件接口：读类所有角色可用，写类需要 operator 及以上
	mux.HandleFunc("GET /api/files", s.withHost(roleAny, s.files.List))
	mux.HandleFunc("GET /api/download", s.withHost(roleAny, s.files.Download))
	mux.HandleFunc("POST /api/upload", s.withHost(roleOperate, s.files.Upload))
	mux.HandleFunc("POST /api/mkdir", s.withHost(roleOperate, s.files.Mkdir))
	mux.HandleFunc("DELETE /api/files", s.withHost(roleOperate, s.files.Remove))

	// WebSocket：终端、RDP、VNC
	mux.HandleFunc("GET /ws", s.wsRoute(inventory.ProtoSSH, gateway.Handler(s.hosts, s.alog)))
	mux.HandleFunc("GET /ws/rdp", s.wsRoute(inventory.ProtoRDP, desktop.RDPHandler(s.hosts, s.alog)))
	mux.HandleFunc("GET /ws/vnc", s.wsRoute(inventory.ProtoVNC, desktop.VNCHandler(s.hosts, s.alog)))

	// 静态资源（含 index.html）
	mux.Handle("GET /", s.static())

	return withLog(mux)
}

/* ---------- 中间件 ---------- */

type roleNeed int

const (
	roleAny roleNeed = iota
	roleOperate
)

// require 校验登录态并把身份放进请求上下文。
func (s *Server) require(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ident, ok := s.am.Get(auth.Token(r))
		if !ok {
			writeJSON(w, http.StatusUnauthorized, apiError("未登录或会话已过期"))
			return
		}
		next(w, r.WithContext(auth.WithIdentity(r.Context(), ident)))
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.require(func(w http.ResponseWriter, r *http.Request) {
		ident, _ := auth.FromContext(r.Context())
		if !ident.IsAdmin() {
			writeJSON(w, http.StatusForbidden, apiError("需要管理员权限"))
			return
		}
		next(w, r)
	})
}

// withHost 在 require 基础上检查角色下限与 ?host= 的主机授权。
func (s *Server) withHost(need roleNeed, next http.HandlerFunc) http.HandlerFunc {
	return s.require(func(w http.ResponseWriter, r *http.Request) {
		ident, _ := auth.FromContext(r.Context())
		if need == roleOperate && !ident.CanOperate() {
			writeJSON(w, http.StatusForbidden, apiError("当前账号为只读，不能执行该操作"))
			return
		}
		hostID := r.URL.Query().Get("host")
		if _, ok := s.hosts.Get(hostID); !ok {
			writeJSON(w, http.StatusNotFound, apiError("未知主机"))
			return
		}
		if !ident.CanHost(hostID) {
			writeJSON(w, http.StatusForbidden, apiError("无权访问该主机"))
			return
		}
		next(w, r)
	})
}

// wsRoute 对 WebSocket 入口做登录、操作权限、主机授权与协议匹配检查。
func (s *Server) wsRoute(proto string, h http.HandlerFunc) http.HandlerFunc {
	return s.require(func(w http.ResponseWriter, r *http.Request) {
		ident, _ := auth.FromContext(r.Context())
		if !ident.CanOperate() {
			writeJSON(w, http.StatusForbidden, apiError("当前账号为只读，不能建立会话"))
			return
		}
		hostID := r.URL.Query().Get("host")
		host, ok := s.hosts.Get(hostID)
		if !ok {
			writeJSON(w, http.StatusNotFound, apiError("未知主机"))
			return
		}
		if !ident.CanHost(hostID) {
			writeJSON(w, http.StatusForbidden, apiError("无权访问该主机"))
			return
		}
		if host.Proto != proto {
			writeJSON(w, http.StatusBadRequest, apiError("主机协议不匹配"))
			return
		}
		h(w, r)
	})
}

/* ---------- 会话 ---------- */

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		User string `json:"user"`
		Pass string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("请求体不合法"))
		return
	}
	ip := auth.ClientIP(r)
	user := strings.TrimSpace(body.User)
	ident, tok, exp, err := s.am.Login(ip, user, body.Pass)
	if err != nil {
		s.alog.Write(map[string]any{"ev": "login_fail", "ip": ip, "by": user, "err": err.Error()})
		writeJSON(w, http.StatusUnauthorized, apiError(err.Error()))
		return
	}
	s.am.SetCookie(w, tok, exp, r.TLS != nil)
	s.alog.Write(map[string]any{"ev": "login_ok", "ip": ip, "by": ident.Name, "role": ident.Role})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": ident, "ttl_min": int(s.am.TTL().Minutes())})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.am.Drop(auth.Token(r))
	s.am.ClearCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	ident, _ := auth.FromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": ident, "ttl_min": int(s.am.TTL().Minutes())})
}

/* ---------- 主机清单 ---------- */

func (s *Server) handleHostsList(w http.ResponseWriter, r *http.Request) {
	ident, _ := auth.FromContext(r.Context())
	all := s.hosts.Views()
	out := make([]inventory.View, 0, len(all))
	for _, v := range all {
		if ident.CanHost(v.ID) {
			out = append(out, v)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "hosts": out})
}

func (s *Server) handleHostCreate(w http.ResponseWriter, r *http.Request) {
	ident, _ := auth.FromContext(r.Context())
	var in inventory.Host
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("请求体不合法"))
		return
	}
	h, err := s.hosts.Add(&in)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError(err.Error()))
		return
	}
	s.alog.Write(map[string]any{"ev": "host_add", "by": ident.Name, "host": h.ID, "proto": h.Proto, "addr": h.Addr})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "host": h.View()})
}

func (s *Server) handleHostUpdate(w http.ResponseWriter, r *http.Request) {
	ident, _ := auth.FromContext(r.Context())
	id := r.PathValue("id")
	var in inventory.UpdateInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("请求体不合法"))
		return
	}
	h, err := s.hosts.Update(id, in)
	if err != nil {
		if errors.Is(err, inventory.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, apiError("主机不存在"))
			return
		}
		writeJSON(w, http.StatusBadRequest, apiError(err.Error()))
		return
	}
	s.alog.Write(map[string]any{"ev": "host_update", "by": ident.Name, "host": h.ID})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "host": h.View()})
}

func (s *Server) handleHostDelete(w http.ResponseWriter, r *http.Request) {
	ident, _ := auth.FromContext(r.Context())
	id := r.PathValue("id")
	if err := s.hosts.Remove(id); err != nil {
		if errors.Is(err, inventory.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, apiError("主机不存在"))
			return
		}
		writeJSON(w, http.StatusInternalServerError, apiError(err.Error()))
		return
	}
	s.alog.Write(map[string]any{"ev": "host_delete", "by": ident.Name, "host": id})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

/* ---------- 用户管理 ---------- */

func userView(u *auth.User) auth.UserView {
	hosts := append([]string(nil), u.Hosts...)
	if hosts == nil {
		hosts = []string{}
	}
	return auth.UserView{
		Name: u.Name, Display: u.Display, Role: u.Role, Hosts: hosts,
		Disabled: u.Disabled, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
	}
}

func (s *Server) handleUsersList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "users": s.users.List()})
}

func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	ident, _ := auth.FromContext(r.Context())
	var in auth.CreateInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("请求体不合法"))
		return
	}
	u, err := s.users.Create(in)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError(err.Error()))
		return
	}
	s.alog.Write(map[string]any{"ev": "user_add", "by": ident.Name, "target": u.Name, "role": u.Role})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": userView(u)})
}

func (s *Server) handleUserUpdate(w http.ResponseWriter, r *http.Request) {
	ident, _ := auth.FromContext(r.Context())
	name := r.PathValue("name")
	var in auth.UpdateInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("请求体不合法"))
		return
	}
	// 防止管理员把自己锁在门外
	if name == ident.Name {
		if in.Disabled != nil && *in.Disabled {
			writeJSON(w, http.StatusBadRequest, apiError("不能停用当前登录账号"))
			return
		}
		if in.Role != nil && strings.TrimSpace(*in.Role) != string(auth.RoleAdmin) {
			writeJSON(w, http.StatusBadRequest, apiError("不能修改当前登录账号的角色"))
			return
		}
	}
	u, pwChanged, err := s.users.Update(name, in)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError(err.Error()))
		return
	}
	if pwChanged || u.Disabled {
		s.am.DropUser(name)
	}
	s.alog.Write(map[string]any{"ev": "user_update", "by": ident.Name, "target": name, "role": u.Role, "disabled": u.Disabled, "pw_changed": pwChanged})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": userView(u)})
}

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	ident, _ := auth.FromContext(r.Context())
	name := r.PathValue("name")
	if name == ident.Name {
		writeJSON(w, http.StatusBadRequest, apiError("不能删除当前登录账号"))
		return
	}
	if err := s.users.Delete(name); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError(err.Error()))
		return
	}
	s.am.DropUser(name)
	s.alog.Write(map[string]any{"ev": "user_delete", "by": ident.Name, "target": name})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

/* ---------- 审计 / 资源状态 / 桌面凭据 ---------- */

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	ident, _ := auth.FromContext(r.Context())
	if !ident.CanOperate() {
		writeJSON(w, http.StatusForbidden, apiError("只读账号不可查看审计"))
		return
	}
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	events, err := audit.Tail(s.cfg.AuditFile, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("读取审计失败: "+err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "events": events})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	ident, _ := auth.FromContext(r.Context())
	host, ok := s.hosts.Get(r.URL.Query().Get("host"))
	if !ok {
		writeJSON(w, http.StatusNotFound, apiError("未知主机"))
		return
	}
	if !ident.CanHost(host.ID) {
		writeJSON(w, http.StatusForbidden, apiError("无权访问该主机"))
		return
	}
	if host.Proto != inventory.ProtoSSH {
		writeJSON(w, http.StatusBadRequest, apiError("仅 SSH 主机支持资源状态采集"))
		return
	}
	st, err := metrics.Collect(host, metricsTimeout)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, apiError("采集失败: "+err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "stats": st})
}

// handleConnectInfo 为 RDP/VNC 下发浏览器端协议栈需要的登录凭据。
// 凭据走已认证的 POST 响应体，不进 URL / 审计日志（旧版把凭据 base64 放在查询串里）。
func (s *Server) handleConnectInfo(w http.ResponseWriter, r *http.Request) {
	ident, _ := auth.FromContext(r.Context())
	if !ident.CanOperate() {
		writeJSON(w, http.StatusForbidden, apiError("当前账号为只读，不能建立会话"))
		return
	}
	host, ok := s.hosts.Get(r.URL.Query().Get("host"))
	if !ok {
		writeJSON(w, http.StatusNotFound, apiError("未知主机"))
		return
	}
	if !ident.CanHost(host.ID) {
		writeJSON(w, http.StatusForbidden, apiError("无权访问该主机"))
		return
	}
	switch host.Proto {
	case inventory.ProtoRDP:
		s.alog.Write(map[string]any{"ev": "connect_info", "proto": "rdp", "host": host.ID, "by": ident.Name})
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "proto": "rdp", "addr": host.Addr, "port": host.Port,
			"user": host.User, "password": host.Password, "domain": host.Domain,
		})
	case inventory.ProtoVNC:
		s.alog.Write(map[string]any{"ev": "connect_info", "proto": "vnc", "host": host.ID, "by": ident.Name})
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "proto": "vnc", "addr": host.Addr, "port": host.Port,
			"user": host.User, "password": host.Password,
		})
	default:
		writeJSON(w, http.StatusBadRequest, apiError("该主机不是图形桌面协议"))
	}
}

/* ---------- 静态资源 ---------- */

func (s *Server) static() http.Handler {
	root := s.cfg.WWWRoot
	fsrv := http.FileServer(http.Dir(root))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/") || p == "/ws" || strings.HasPrefix(p, "/ws/") {
			http.NotFound(w, r)
			return
		}
		if p == "/" || p == "/index.html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeFile(w, r, filepath.Join(root, "index.html"))
			return
		}
		// 显式 MIME：Windows 注册表常把 .js 映射成 text/plain，浏览器会拒绝加载 ES 模块
		switch strings.ToLower(path.Ext(p)) {
		case ".js", ".mjs":
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		case ".wasm":
			w.Header().Set("Content-Type", "application/wasm")
		case ".css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
		case ".html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		case ".json":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
		}
		if strings.HasPrefix(p, "/vendor/") {
			w.Header().Set("Cache-Control", "public, max-age=3600")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		fsrv.ServeHTTP(w, r)
	})
}

/* ---------- 工具 ---------- */

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func apiError(msg string) map[string]any {
	return map[string]any{"ok": false, "error": msg}
}

// withLog 只记录方法/路径/状态码，不记录查询串（避免参数进日志）。
func withLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/vendor/") {
			next.ServeHTTP(w, r)
			return
		}
		rec := &codeRecorder{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(rec, r)
		log.Printf("%s %s %d", r.Method, r.URL.Path, rec.code)
	})
}

type codeRecorder struct {
	http.ResponseWriter
	code int
}

func (c *codeRecorder) WriteHeader(code int) {
	c.code = code
	c.ResponseWriter.WriteHeader(code)
}

// Hijack 透传底层连接：WebSocket 升级依赖 http.Hijacker，包装器必须实现它。
func (c *codeRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := c.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("底层 ResponseWriter 不支持 Hijack")
	}
	return h.Hijack()
}

// Flush 透传：流式下载时及时把缓冲刷给客户端。
func (c *codeRecorder) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}