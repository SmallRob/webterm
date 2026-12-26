// Package inventory 维护受管主机清单。
//
// 清单里的密码/私钥只在本进程内使用，任何 HTTP 响应都不下发。
package inventory

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
)

// Host 是一台受管主机。
type Host struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Addr       string   `json:"addr"`
	Port       int      `json:"port"`
	User       string   `json:"user"`
	Password   string   `json:"password,omitempty"`
	PrivateKey string   `json:"private_key,omitempty"`
	Passphrase string   `json:"passphrase,omitempty"`
	Env        string   `json:"env,omitempty"`
	Tags       []string `json:"tags,omitempty"`
}

// View 是下发给前端的脱敏视图。
type View struct {
	ID   string   `json:"id"`
	Name string   `json:"name"`
	Addr string   `json:"addr"`
	Port int      `json:"port"`
	User string   `json:"user"`
	Env  string   `json:"env,omitempty"`
	Tags []string `json:"tags,omitempty"`
}

// Store 是线程安全的主机索引。
type Store struct {
	mu    sync.RWMutex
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
	s := &Store{byID: make(map[string]*Host, len(list))}
	for _, h := range list {
		if h == nil {
			continue
		}
		h.ID = strings.TrimSpace(h.ID)
		h.Addr = strings.TrimSpace(h.Addr)
		if h.ID == "" || h.Addr == "" {
			return nil, fmt.Errorf("主机清单存在缺少 id 或 addr 的条目")
		}
		if h.Port <= 0 {
			h.Port = 22
		}
		if _, dup := s.byID[h.ID]; dup {
			return nil, fmt.Errorf("主机清单 id 重复: %s", h.ID)
		}
		s.byID[h.ID] = h
		s.order = append(s.order, h.ID)
	}
	return s, nil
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
		h := s.byID[id]
		out = append(out, View{ID: h.ID, Name: h.Name, Addr: h.Addr, Port: h.Port, User: h.User, Env: h.Env, Tags: h.Tags})
	}
	return out
}
