// webterm 是一个自研的 Web 运维网关：多用户登录 + 主机清单 + 浏览器终端 / RDP / VNC + 文件与资源状态。
//
// 用法：
//   webterm -hash <明文密码>                       生成 bcrypt 哈希（填进 config.json 的 admin.password_hash）
//   webterm -c config.json                         启动服务（首次启动按 config.admin 创建首个管理员）
//   webterm -c config.json -reset admin -pw <密码>  重置（或创建）指定用户的密码后退出
//   webterm -c config.json -listen :18080          覆盖监听地址
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"

	"webterm/internal/api"
	"webterm/internal/audit"
	"webterm/internal/auth"
	"webterm/internal/config"
	"webterm/internal/inventory"
)

const version = "0.3.0"

func main() {
	var (
		cfgPath   = flag.String("c", "config.json", "配置文件路径")
		listen    = flag.String("listen", "", "覆盖监听地址，如 127.0.0.1:18080")
		wwwRoot   = flag.String("www", "", "覆盖静态资源目录")
		hashPw    = flag.String("hash", "", "生成 bcrypt 哈希后退出")
		resetUser = flag.String("reset", "", "重置（或创建）指定用户的密码后退出，配合 -pw")
		resetPass = flag.String("pw", "", "配合 -reset 使用的新密码")
		resetRole = flag.String("role", "admin", "配合 -reset 创建新用户时的角色")
		showVer   = flag.Bool("version", false, "打印版本并退出")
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
		fmt.Println("webterm", version)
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

	users, err := auth.LoadUsers(cfg.UsersFile)
	if err != nil {
		log.Fatalf("[fatal] %v", err)
	}

	// 找回密码 / 命令行建号：不依赖服务是否在跑
	if *resetUser != "" {
		if *resetPass == "" {
			log.Fatalf("[fatal] -reset 需要同时提供 -pw <新密码>")
		}
		if err := users.ResetPassword(*resetUser, *resetPass, *resetRole); err != nil {
			log.Fatalf("[fatal] %v", err)
		}
		fmt.Printf("已更新用户 %s 的密码（%s）\n", *resetUser, cfg.UsersFile)
		return
	}

	if users.Count() == 0 {
		if err := users.SeedAdmin(cfg.Admin.User, cfg.Admin.PasswordHash); err != nil {
			log.Fatalf("[fatal] 初始化管理员失败: %v", err)
		}
		log.Printf("[boot] 已按 config.admin 创建首个管理员 %q（写入 %s），之后请在页面「管理」维护账号", cfg.Admin.User, cfg.UsersFile)
	}

	hostsStore, err := inventory.Load(cfg.HostsFile)
	if err != nil {
		log.Fatalf("[fatal] %v", err)
	}
	alog, err := audit.Open(cfg.AuditFile)
	if err != nil {
		log.Fatalf("[fatal] 打开审计文件失败: %v", err)
	}
	defer alog.Close()

	am := auth.NewManager(users,
		time.Duration(cfg.SessionTTLMin)*time.Minute,
		cfg.MaxLoginFail, time.Duration(cfg.LockMinutes)*time.Minute,
	)
	srv := api.New(cfg, hostsStore, users, am, alog)

	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	log.Printf("[boot] webterm %s listen=%s hosts=%s users=%s audit=%s www=%s",
		version, cfg.Listen, cfg.HostsFile, cfg.UsersFile, cfg.AuditFile, cfg.WWWRoot)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("[fatal] %v", err)
	}
}