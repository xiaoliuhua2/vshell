package server

import (
	"database/sql"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Store 是重建版的持久化层：默认使用 SQLite（db/data.db，表结构与原版一致）；
// 为兼容既有测试/旧部署，-data 传 *.json 路径时仍走旧 JSON 文件模式。
// 原程序是 C6lx6v7t（5 把锁的管理器 + dXlXi3.N6U3Ne_g，SQLite db/data.db）。
type Store struct {
	mu        sync.RWMutex
	path      string
	db        *sql.DB
	jsonMode  bool
	Clients   map[int]*Client   `json:"clients"`
	Listeners map[int]*Listener `json:"listeners"`
	Tunnels   map[int]*Tunnel   `json:"tunnels"`
	Hosts     map[int]*Host     `json:"hosts"`

	nextClient   int `json:"next_client"`
	nextListener int `json:"next_listener"`
	nextTunnel   int `json:"next_tunnel"`
	nextHost     int `json:"next_host"`
}

func newStore(path string) *Store {
	s := &Store{
		path:       path,
		Clients:    map[int]*Client{},
		Listeners:  map[int]*Listener{},
		Tunnels:    map[int]*Tunnel{},
		Hosts:      map[int]*Host{},
		nextClient: 1, nextListener: 1, nextTunnel: 1, nextHost: 1,
	}
	migrated := false
	if path != "" {
		s.jsonMode = strings.HasSuffix(strings.ToLower(path), ".json")
		if s.jsonMode {
			if b, err := os.ReadFile(path); err == nil {
				_ = json.Unmarshal(b, s)
			}
		} else {
			fresh, err := openSQLite(s, path)
			if err != nil {
				log.Fatalf("open sqlite %s: %v", path, err)
			}
			if fresh && migrateLegacyJSON(s, path) {
				migrated = true
			}
		}
	}
	if s.Clients == nil {
		s.Clients = map[int]*Client{}
	}
	if s.Listeners == nil {
		s.Listeners = map[int]*Listener{}
	}
	if s.Tunnels == nil {
		s.Tunnels = map[int]*Tunnel{}
	}
	if s.Hosts == nil {
		s.Hosts = map[int]*Host{}
	}
	for id := range s.Clients {
		if id >= s.nextClient {
			s.nextClient = id + 1
		}
	}
	for id := range s.Listeners {
		if id >= s.nextListener {
			s.nextListener = id + 1
		}
	}
	for id := range s.Tunnels {
		if id >= s.nextTunnel {
			s.nextTunnel = id + 1
		}
	}
	for id := range s.Hosts {
		if id >= s.nextHost {
			s.nextHost = id + 1
		}
	}
	// 原版重启后运行态重置（130 oracle 实测：重启 vshell 后所有 listeners Status 变 false、
	// 需重新 /api/listener/start；客户端 IsConnect 也回落为 false）。重建版启动不自动拉起监听器，
	// 因此加载时同步清零，避免出现“列表显示运行中但端口未监听、再点启动却报 already start”。
	for _, l := range s.Listeners {
		l.Status = false
	}
	for _, c := range s.Clients {
		c.IsConnect = false
	}
	if migrated {
		if err := s.saveLocked(); err != nil {
			log.Printf("migrate legacy json to sqlite: %v", err)
		}
	}
	return s
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	if !s.jsonMode {
		return saveSQLiteLocked(s)
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// ---- Client ----

func (s *Store) listClients(page, pageSize, status int, field, order, search string) ([]*Client, int) {
	s.mu.RLock()
	items := make([]*Client, 0, len(s.Clients))
	for _, c := range s.Clients {
		items = append(items, c)
	}
	s.mu.RUnlock()
	kw := strings.ToLower(search)
	out := items[:0:0]
	for _, c := range items {
		if status == 1 && !c.Status {
			continue
		}
		if kw != "" && !strings.Contains(strings.ToLower(c.Addr+c.Remark+c.LocalIP+c.HostName+c.ProcessName+c.OsName+c.UserName+c.Tp), kw) {
			continue
		}
		out = append(out, c)
	}
	sortClients(out, field, order)
	total := len(out)
	return pageSlice(out, page, pageSize), total
}

// sortClients：130 原版 List 忽略 field/order 参数，按 SQLite 插入序（Id 升序）返回。
func sortClients(items []*Client, _ string, _ string) {
	sort.SliceStable(items, func(i, j int) bool { return items[i].Id < items[j].Id })
}

func (s *Store) deleteClient(id int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, existed := s.Clients[id]
	delete(s.Clients, id)
	// 幂等执行单行 DELETE（即使内存中已不存在，也确保清理 SQLite 中可能的残留行）
	_ = s.delClientRowLocked(id)
	return existed
}

// ---- Listener ----

func (s *Store) listListeners(page, pageSize, status int, mode, field, order, search string) ([]*Listener, int) {
	s.mu.RLock()
	items := make([]*Listener, 0, len(s.Listeners))
	for _, l := range s.Listeners {
		items = append(items, l)
	}
	s.mu.RUnlock()
	out := items[:0:0]
	kw := strings.ToLower(search)
	for _, l := range items {
		if status > 0 && l.Status != (status == 1) {
			continue
		}
		if mode != "" && !strings.EqualFold(l.Mode, mode) {
			continue
		}
		if kw != "" && !strings.Contains(strings.ToLower(l.Remark+l.Mode+l.ListenAddr+l.ConnectAddr+l.Vkey+l.DNSDomain), kw) {
			continue
		}
		out = append(out, l)
	}
	_ = field
	_ = order
	// 原版忽略 field/order（130 实测 order=desc 仍按 Id 升序），按 Id 升序返回。
	sort.SliceStable(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	total := len(out)
	return pageSlice(out, page, pageSize), total
}

// ---- Tunnel ----

func (s *Store) listTunnels(page, pageSize int, mode, field, order, search string) ([]*Tunnel, int) {
	s.mu.RLock()
	items := make([]*Tunnel, 0, len(s.Tunnels))
	for _, t := range s.Tunnels {
		items = append(items, t)
	}
	s.mu.RUnlock()
	out := items[:0:0]
	kw := strings.ToLower(search)
	for _, t := range items {
		if mode != "" && !strings.EqualFold(t.Mode, mode) {
			continue
		}
		if kw != "" && !strings.Contains(strings.ToLower(t.Remark+t.Mode+t.TargetAddr+t.ServerIp+t.Username), kw) {
			continue
		}
		out = append(out, t)
	}
	_ = field
	_ = order
	sort.SliceStable(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	total := len(out)
	return pageSlice(out, page, pageSize), total
}

// pageSlice 按 1 起始页切页；pageSize<=0 时返回全部。
func pageSlice[T any](items []T, page, pageSize int) []T {
	if pageSize <= 0 {
		return items
	}
	if page <= 0 {
		page = 1
	}
	start := (page - 1) * pageSize
	if start >= len(items) {
		return []T{}
	}
	end := start + pageSize
	if end > len(items) {
		end = len(items)
	}
	return items[start:end]
}
