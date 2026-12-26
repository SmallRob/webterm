// Package config 负责加载与校验运行配置。
//
// 设计取向：单文件 JSON、零外部配置中心、所有可调项都有安全默认值，
// 缺失即报错而不是静默降级（避免误把空密码当允许登录）。
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Admin 仅作首次启动的种子账号：users.json 不存在时用它创建首个管理员。
// 之后用户与密码都在 users.json 里管理（页面「管理」或 `webterm -reset`）。
type Admin struct {
	User         string `json:"user"`
	PasswordHash string `json:"password_hash"`
}

// Config 是进程级配置。
type Config struct {
	Listen        string `json:"listen"`
	SessionTTLMin int    `json:"session_ttl_min"`
	MaxLoginFail  int    `json:"max_login_fail"`
	LockMinutes   int    `json:"lock_minutes"`
	HostsFile     string `json:"hosts_file"`
	UsersFile     string `json:"users_file"`
	AuditFile     string `json:"audit_file"`
	WWWRoot       string `json:"www_root"`
	Admin         Admin  `json:"admin"`
}

func defaults(c *Config) {
	if strings.TrimSpace(c.Listen) == "" {
		c.Listen = "127.0.0.1:18080"
	}
	if c.SessionTTLMin <= 0 {
		c.SessionTTLMin = 480
	}
	if c.MaxLoginFail <= 0 {
		c.MaxLoginFail = 5
	}
	if c.LockMinutes <= 0 {
		c.LockMinutes = 10
	}
	if strings.TrimSpace(c.HostsFile) == "" {
		c.HostsFile = "hosts.json"
	}
	if strings.TrimSpace(c.UsersFile) == "" {
		c.UsersFile = "users.json"
	}
	if strings.TrimSpace(c.AuditFile) == "" {
		c.AuditFile = "audit.jsonl"
	}
	if strings.TrimSpace(c.WWWRoot) == "" {
		c.WWWRoot = "web"
	}
}

// NeedsSeed 判断是否需要用 config.admin 播种首个管理员（用户文件尚不存在）。
func (c *Config) NeedsSeed() bool {
	_, err := os.Stat(c.UsersFile)
	return os.IsNotExist(err)
}

// validate 目前只做占位：首个管理员的合法性在 SeedAdmin 时校验
// （这样即使 config.admin 种子无效，`webterm -reset` 仍能找回账号）。
func (c *Config) validate() error { return nil }

// Load 读取并校验配置文件。
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置失败: %w", err)
	}
	c := &Config{}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("解析配置失败: %w", err)
	}
	defaults(c)
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}