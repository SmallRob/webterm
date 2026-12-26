// webterm 是一个自研的 Web SSH 网关：单管理员登录 + 主机清单 + 浏览器终端。
//
// 用法：
//   webterm -hash <明文密码>          生成 bcrypt 哈希（写进 config.json）
//   webterm -c config.json            启动服务
//   webterm -c config.json -listen :18080
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"webterm/internal/audit"
	"webterm/internal/auth"
	"webterm/internal/config"
	"webterm/internal/files"
	"webterm/internal/gateway"
	"webterm/internal/inventory"
)

func main() {
	var (
		cfgPath  = flag.String("c", "config.json", "配置文件路径")
		listen   = flag.String("listen", "", "覆盖监听地址，如 127.0.0.1:18080")
		wwwRoot  = flag.String("www", "", "覆盖静态资源目录")
		hashPw   = flag.String("hash", "", "生成 bcrypt 哈希后退出")
		showVer  = flag.Bool("version", false, "打印版本并退出")
		versionT = "0.2.0"
	)
	flag.Parse()

	if *hashPw != "" {
		h, err := auth.HashPassword(*hashPw)
		if err != nil {
			log.Fatalf("生成哈希失败: %v", err)
		}
		fmt.Println(h)
		return
	}
	if *showVer {
		fmt.Println("webterm", versionT)
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("[fatal] %v", err)
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	if *wwwRoot != "" {
		cfg.WWWRoot = *wwwRoot
	}

	store, err := inventory.Load(cfg.HostsFile)
	if err != nil {
		log.Fatalf("[fatal] %v", err)
	}
	alog, err := audit.Open(cfg.AuditFile)
	if err != nil {
		log.Fatalf("[fatal] 打开审计文件失败: %v", err)
	}
	defer alog.Close()

	am := auth.NewManager(
		cfg.Admin.User, cfg.Admin.PasswordHash,
		time.Duration(cfg.SessionTTLMin)*time.Minute,
		cfg.MaxLoginFail, time.Duration(cfg.LockMinutes)*time.Minute,
	)

	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			User string `json:"user"`
			Pass string `json:"password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求体不合法"})
			return
		}
		ip := auth.ClientIP(r)
		tok, exp, err := am.Login(ip, strings.TrimSpace(body.User), body.Pass)
		if err != nil {
			alog.Write(map[string]any{"ev": "login_fail", "ip": ip, "user": body.User})
			reply(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		am.SetCookie(w, tok, exp, r.TLS != nil)
		alog.Write(map[string]any{"ev": "login_ok", "ip": ip, "user": body.User})
		reply(w, http.StatusOK, map[string]any{"ok": true, "user": body.User})
	})

	mux.HandleFunc("POST /api/logout", am.Require(func(w http.ResponseWriter, r *http.Request) {
		am.Drop(auth.Token(r))
		am.ClearCookie(w)
		reply(w, http.StatusOK, map[string]any{"ok": true})
	}))

	mux.HandleFunc("GET /api/session", am.Require(func(w http.ResponseWriter, r *http.Request) {
		user, _ := am.Get(auth.Token(r))
		reply(w, http.StatusOK, map[string]any{"ok": true, "user": user, "ttl_min": int(am.TTL().Minutes())})
	}))

	mux.HandleFunc("GET /api/hosts", am.Require(func(w http.ResponseWriter, r *http.Request) {
		reply(w, http.StatusOK, map[string]any{"ok": true, "hosts": store.Views()})
	}))

	mux.HandleFunc("GET /ws", am.Require(gateway.Handler(store, alog)))

	// 文件管理（SFTP）
	fh := files.New(store, alog)
	mux.HandleFunc("GET /api/files", am.Require(fh.List))
	mux.HandleFunc("DELETE /api/files", am.Require(fh.Remove))
	mux.HandleFunc("GET /api/download", am.Require(fh.Download))
	mux.HandleFunc("POST /api/upload", am.Require(fh.Upload))
	mux.HandleFunc("POST /api/mkdir", am.Require(fh.Mkdir))

	// 审计查询：只读最近 N 条，供页面「审计」面板使用
	mux.HandleFunc("GET /api/audit", am.Require(func(w http.ResponseWriter, r *http.Request) {
		limit := 100
		if v := r.URL.Query().Get("limit"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1000 {
				limit = n
			}
		}
		events, err := audit.Tail(cfg.AuditFile, limit)
		if err != nil {
			reply(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "读取审计失败: " + err.Error()})
			return
		}
		reply(w, http.StatusOK, map[string]any{"ok": true, "events": events})
	}))

	index := filepath.Join(cfg.WWWRoot, "index.html")
	static := http.FileServer(http.Dir(cfg.WWWRoot))
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.ServeFile(w, r, index)
			return
		}
		static.ServeHTTP(w, r)
	})

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           withLog(mux),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	log.Printf("[boot] webterm %s listen=%s hosts=%s audit=%s www=%s",
		versionT, cfg.Listen, cfg.HostsFile, cfg.AuditFile, cfg.WWWRoot)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("[fatal] %v", err)
	}
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// withLog 只记录方法/路径/状态码，不记录查询串（避免主机 id 之外的参数进日志）。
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

func init() { _ = os.Getenv } // 保持 os 引用，便于后续接入环境变量覆盖
