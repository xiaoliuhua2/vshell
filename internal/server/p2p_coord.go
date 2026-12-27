package server

import (
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// P2P UDP 打洞协调器（在 p2p_port / p2p_port+1 / p2p_port+2 三个 UDP 端口上运行）。
// 协议规则（与 NPS 派生的 p2pm/p2pv/p2pp 体系一致）：
//   - 客户端注册报文内容 = "<md5Password>*#*<role>*#*"，role 为 "p2pv"(访问端) 或 "p2pp"(被控提供端)；
//   - 三个端口槽位相互独立维护 key -> 双方 UDP 公网映射地址；
//   - 同一槽位内收集到同 key 的双方地址后，把对方 "IP:Port" 文本回写给各自 UDP 源地址并清除记录；
//   - 双方以三次不同端口映射结果预测 NAT 端口增量并进行点对点打洞。
// 仅在 setting.conf 配置了非零 p2p_port 时启动（未配置时不占端口，与原版一致）。

type p2pCoordPair struct {
	visitor  *net.UDPAddr
	provider *net.UDPAddr
	updated  time.Time
}

type p2pCoordServer struct {
	port  int
	mu    sync.Mutex
	items map[string]*p2pCoordPair
	conn  *net.UDPConn
}

func startP2PCoordinator() {
	if appCfg == nil || appCfg.P2PPort == "" {
		return
	}
	base, err := strconv.Atoi(strings.TrimSpace(appCfg.P2PPort))
	if err != nil || base <= 0 || base+2 > 65535 {
		return
	}
	for i := 0; i < 3; i++ {
		cs := &p2pCoordServer{port: base + i, items: make(map[string]*p2pCoordPair)}
		go func(s *p2pCoordServer) {
			if err := s.serve(); err != nil {
				log.Printf("p2p coordinator port %d stopped: %v", s.port, err)
			}
		}(cs)
	}
	log.Printf("p2p coordinator listening on UDP %d-%d", base, base+2)
}

func (s *p2pCoordServer) serve() error {
	addr := &net.UDPAddr{IP: net.IPv4zero, Port: s.port}
	uc, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	s.conn = uc
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			s.expireStale(120 * time.Second)
		}
	}()

	buf := make([]byte, 4096)
	for {
		n, src, err := uc.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		msg := string(buf[:n])
		go s.onRegister(src, msg)
	}
}

func (s *p2pCoordServer) expireStale(maxAge time.Duration) {
	now := time.Now()
	s.mu.Lock()
	for k, v := range s.items {
		if now.Sub(v.updated) > maxAge {
			delete(s.items, k)
		}
	}
	s.mu.Unlock()
}

func (s *p2pCoordServer) onRegister(src *net.UDPAddr, msg string) {
	parts := strings.Split(msg, "*#*")
	if len(parts) < 2 || parts[0] == "" {
		return
	}
	key, role := parts[0], parts[1]
	s.mu.Lock()
	e := s.items[key]
	if e == nil {
		e = &p2pCoordPair{}
		s.items[key] = e
	}
	e.updated = time.Now()
	switch role {
	case "p2pv":
		e.visitor = src
	case "p2pp":
		e.provider = src
	default:
		s.mu.Unlock()
		return
	}
	if e.visitor != nil && e.provider != nil {
		vA, pA := e.visitor, e.provider
		delete(s.items, key)
		s.mu.Unlock()
		// 双方互发对方公网映射地址文本
		if _, err := s.conn.WriteToUDP([]byte(pA.String()), vA); err == nil {
			_, _ = s.conn.WriteToUDP([]byte(vA.String()), pA)
			log.Printf("p2p coord port %d paired: visitor=%s provider=%s", s.port, vA.String(), pA.String())
		}
		return
	}
	s.mu.Unlock()
}
