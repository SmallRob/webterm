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

// Admin 是唯一的运维登录账号。密码只存 bcrypt 哈希。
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
	if strings.TrimSpace(c.AuditFile) == "" {
		c.AuditFile = "audit.jsonl"
	}
	if strings.TrimSpace(c.WWWRoot) == "" {
		c.WWWRoot = "web"
	}
}

func (c *Config) validate() error {
	if strings.TrimSpace(c.Admin.User) == "" {
		return fmt.Errorf("config: admin.user 不能为空")
	}
	if !strings.HasPrefix(c.Admin.PasswordHash, "$2") {
		return fmt.Errorf("config: admin.password_hash 必须是 bcrypt 哈希，用 `webterm -hash 你的密码` 生成")
	}
	return nil
}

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
