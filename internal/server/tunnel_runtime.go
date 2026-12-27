package server

import (
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"sync"
)

// 隧道任务控制面运行时（原版 BIMG50MET8U / DPrrOv / IjOpKUcjO / AydhDtboo.ZWXK4kfS 的可观测行为，130 实测）。
//
// 已还原（130 对照）：
//   - 合法 Mode：socks5 / http / tcp / udp / secret / p2p；其它 → "the mode is not correct"
//   - socks5/http/tcp：TCP 监听 *:Port（ServerIp 非空时绑 ServerIp:Port）；udp：UDP 监听；secret/p2p：不占端口
//   - secret/p2p 的 Password 登记到全局唯一表，后续任何 Add/Edit 的 Password 命中该表 → "secret mode keys %s must be unique"
//   - 端口预检（Add 落库前 / Edit 改 Port 时）：tcp 家族试 net.Listen、udp 试 ListenPacket，占用 → 端口错误文案
//
// 尚未还原（数据面）：本地监听 accept 到连接后的隧道转发（经 agent 的 chan/p2pm 通道到目标）未实现，
// 目前 accept 后立即关闭；UDP 只绑定不转发。控制面/状态/错误语义与列表现已和原版对齐。

const tunnelPortErr = "The port cannot be opened because it may has been occupied or is no longer allowed."

type activeTunnel struct {
	ln   net.Listener
	pc   net.PacketConn
	done chan struct{}
	t    *Tunnel

	udpMu   sync.Mutex
	udpSess map[string]*tunnelUDPSession
}

func (a *activeTunnel) Close() {
	close(a.done)
	if a.ln != nil {
		_ = a.ln.Close()
	}
	if a.pc != nil {
		_ = a.pc.Close()
	}
	// 关闭 UDP 隧道会话对应的 mux 流
	a.udpMu.Lock()
	for k, sess := range a.udpSess {
		if sess.st != nil {
			sess.st.closeStream()
		}
		if sess.direct != nil {
			_ = sess.direct.Close()
		}
		delete(a.udpSess, k)
	}
	a.udpMu.Unlock()
}

var tunnelRT = struct {
	mu     sync.Mutex
	active map[int]*activeTunnel
}{active: map[int]*activeTunnel{}}

var tunnelSecret = struct {
	mu   sync.Mutex
	keys map[string]int // Password -> tunnel Id
}{keys: map[string]int{}}

func tunnelModeValid(mode string) bool {
	switch mode {
	case "socks5", "http", "tcp", "udp", "secret", "p2p":
		return true
	}
	return false
}

func tunnelIsSecretMode(mode string) bool { return mode == "secret" || mode == "p2p" }

// tunnelPortCheck 复刻 ZWXK4kfS 的端口预检（按 mode 选择 tcp/udp；secret/p2p 与未知模式不占端口）。
func tunnelPortCheck(port int, mode string) bool {
	addr := net.JoinHostPort("", strconv.Itoa(port))
	switch mode {
	case "udp":
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return false
		}
		_ = pc.Close()
		return true
	case "socks5", "http", "tcp":
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return false
		}
		_ = ln.Close()
		return true
	default:
		return true
	}
}

func tunnelSecretKeyInUse(password string, selfId int) bool {
	if password == "" {
		return false
	}
	tunnelSecret.mu.Lock()
	defer tunnelSecret.mu.Unlock()
	id, ok := tunnelSecret.keys[password]
	return ok && id != selfId
}

func tunnelSecretRegister(password string, id int) {
	if password == "" {
		return
	}
	tunnelSecret.mu.Lock()
	tunnelSecret.keys[password] = id
	tunnelSecret.mu.Unlock()
}

func tunnelSecretUnregister(password string, id int) {
	if password == "" {
		return
	}
	tunnelSecret.mu.Lock()
	if cur, ok := tunnelSecret.keys[password]; ok && cur == id {
		delete(tunnelSecret.keys, password)
	}
	tunnelSecret.mu.Unlock()
}

// startTunnelRuntime 启动本地监听（控制面）。
//
// 返回错误：非法 mode → "the mode is not correct"；绑定失败 → net 错误。
// 调用方在 Add 里对绑定失败按原版“吞掉”（RunStatus=false 但仍 add success），Start/Edit 里按错误处理。
func startTunnelRuntime(t *Tunnel) error {
	if t.Flow == nil {
		t.Flow = &Flow{}
	}
	if !tunnelModeValid(t.Mode) {
		return errors.New("the mode is not correct")
	}
	host := t.ServerIp
	addr := net.JoinHostPort(host, strconv.Itoa(t.Port))
	a := &activeTunnel{done: make(chan struct{}), t: t, udpSess: map[string]*tunnelUDPSession{}}
	switch t.Mode {
	case "secret", "p2p":
		// 无本地端口
	case "udp":
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return err
		}
		a.pc = pc
	default: // socks5/http/tcp
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		a.ln = ln
	}
	tunnelRT.mu.Lock()
	if old, ok := tunnelRT.active[t.Id]; ok {
		tunnelRT.mu.Unlock()
		_ = old
		a.Close()
		return nil
	}
	tunnelRT.active[t.Id] = a
	tunnelRT.mu.Unlock()
	if a.ln != nil {
		go tunnelAcceptLoop(a)
	}
	if a.pc != nil {
		go tunnelUDPLoop(a)
	}
	return nil
}

// tunnelAcceptLoop 按隧道模式分派接入连接（tcp/socks5/http；数据面见 tunnel_data.go）。
func tunnelAcceptLoop(a *activeTunnel) {
	for {
		conn, err := a.ln.Accept()
		if err != nil {
			select {
			case <-a.done:
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Temporary() {
					continue
				}
				return
			}
		}
		go handleTunnelAccept(a, conn)
	}
}

func stopTunnelRuntime(id int) bool {
	tunnelRT.mu.Lock()
	a, ok := tunnelRT.active[id]
	if ok {
		delete(tunnelRT.active, id)
	}
	tunnelRT.mu.Unlock()
	if ok {
		a.Close()
	}
	return ok
}

func tunnelRuntimeActive(id int) bool {
	tunnelRT.mu.Lock()
	defer tunnelRT.mu.Unlock()
	_, ok := tunnelRT.active[id]
	return ok
}

// ---------- TunnelController handlers ----------

func tunnelFromParams(c *Ctx) *Tunnel {
	localProxy := c.Bool("LocalProxy")
	target := c.Str("Target")
	t := &Tunnel{
		Port:       c.Int("Port"),
		ServerIp:   c.Str("ServerIp"),
		Mode:       c.Str("Mode"),
		Status:     true, // 原版 API Add/Edit 创建的 Tunnel 记录 Status=true（sert 校验 task.Status）
		Username:   c.Str("Username"),
		Password:   c.Str("Password"),
		Remark:     c.Str("Remark"),
		LocalPath:  c.Str("LocalPath"),
		StripPre:   c.Str("StripPre"),
		TargetAddr: target,
		Target:     &Target{TargetStr: target, LocalProxy: localProxy},
		Flow:       &Flow{FlowLimit: int64(c.Int("FlowLimit"))},
	}
	return t
}

// TunnelController.Add（0x183a2c0）：
// Id 先自增消耗 → 端口预检（失败回端口错误，不落库）→ GetClient(ClientId) 失败回 "未找到客户端" →
// NewTask（secret/p2p 的 Password 进全局唯一表，重复 → "secret mode keys %s must be unique"；落库）→
// BIMG50MET8U（非法 mode → "the mode is not correct" 且条目保留 RunStatus=false；绑定失败吞掉仍 add success）→ "add success"。
func handleTunnelAdd(c *Ctx) error {
	t := tunnelFromParams(c)
	appStore.mu.Lock()
	t.Id = appStore.nextTunnel
	appStore.nextTunnel++
	clientId := c.Int("ClientId")
	appStore.mu.Unlock()

	if !tunnelPortCheck(t.Port, t.Mode) {
		c.Err(tunnelPortErr)
		return nil
	}
	appStore.mu.RLock()
	client, ok := appStore.Clients[clientId]
	appStore.mu.RUnlock()
	if !ok {
		c.Err("未找到客户端")
		return nil
	}
	t.Client = client
	if tunnelSecretKeyInUse(t.Password, t.Id) {
		c.Err(fmt.Sprintf("secret mode keys %s must be unique", t.Password))
		return nil
	}
	if tunnelIsSecretMode(t.Mode) {
		tunnelSecretRegister(t.Password, t.Id)
	}
	appStore.mu.Lock()
	appStore.Tunnels[t.Id] = t
	_ = appStore.saveTunnelRowLocked(t)
	appStore.mu.Unlock()

	if err := startTunnelRuntime(t); err != nil {
		if err.Error() == "the mode is not correct" {
			_ = appStore.saveTunnelRow(t)
			c.Err(err.Error())
			return nil
		}
		// 绑定失败（如 ServerIp 非本机地址）：原版实测仍回 add success、RunStatus 保持 false。
		log.Printf("tunnel %d add start: %v", t.Id, err)
		_ = appStore.saveTunnelRow(t)
		c.OKMessage("add success")
		return nil
	}
	t.RunStatus = true
	appStore.mu.Lock()
	_ = appStore.saveTunnelRowLocked(t)
	appStore.mu.Unlock()
	c.OKMessage("add success")
	return nil
}

// TunnelController.Edit（0x1839ca0）：
// Id→GetTask（不存在 "not found"）→ ClientId→GetClient（失败 "modified error,the client is not exist"）→
// Port 变化时用旧 Mode 做端口预检（失败回端口错误并返回）→ 更新字段（Target/LocalProxy 等）→ UpdateTask →
// 无条件 Stop + Start（重启任务，含已停止的也会被拉起；非法/绑定失败 RunStatus=false）→ 一律回 "modified success"。
func handleTunnelEdit(c *Ctx) error {
	id := c.Int("Id")
	appStore.mu.Lock()
	t, ok := appStore.Tunnels[id]
	if !ok {
		appStore.mu.Unlock()
		c.Err("not found")
		return nil
	}
	clientId := c.Int("ClientId")
	client, cok := appStore.Clients[clientId]
	appStore.mu.Unlock()
	if !cok {
		c.Err("modified error,the client is not exist")
		return nil
	}
	newPort := c.Int("Port")
	if newPort != t.Port {
		oldMode := t.Mode
		if !tunnelPortCheck(newPort, oldMode) {
			c.Err(tunnelPortErr)
			return nil
		}
		t.Port = newPort
	}
	oldMode, oldPw := t.Mode, t.Password
	t.ServerIp = c.Str("ServerIp")
	t.Mode = c.Str("Mode")
	target := c.Str("Target")
	t.Username = c.Str("Username")
	t.Password = c.Str("Password")
	t.Remark = c.Str("Remark")
	t.LocalPath = c.Str("LocalPath")
	t.StripPre = c.Str("StripPre")
	t.TargetAddr = target
	t.Target = &Target{TargetStr: target, LocalProxy: c.Bool("LocalProxy")}
	t.Client = client
	if _, has := c.params["FlowLimit"]; has {
		if t.Flow == nil {
			t.Flow = &Flow{}
		}
		t.Flow.FlowLimit = int64(c.Int("FlowLimit"))
	}
	if tunnelIsSecretMode(oldMode) {
		tunnelSecretUnregister(oldPw, t.Id)
	}
	if tunnelIsSecretMode(t.Mode) {
		tunnelSecretRegister(t.Password, t.Id)
	}
	appStore.mu.Lock()
	_ = appStore.saveTunnelRowLocked(t)
	appStore.mu.Unlock()

	// 重启：先停旧 socket，再按新参数启动
	stopTunnelRuntime(t.Id)
	t.RunStatus = false
	if err := startTunnelRuntime(t); err == nil {
		t.RunStatus = true
	}
	appStore.mu.Lock()
	_ = appStore.saveTunnelRowLocked(t)
	appStore.mu.Unlock()
	c.OKMessage("modified success")
	return nil
}

// TunnelController.Start（0x1839ba0）：GetTask/BIMG 失败一律 "start error"；重复 start 也回 "start success"（实测）。
func handleTunnelStart(c *Ctx) error {
	id := c.Int("id")
	appStore.mu.Lock()
	t, ok := appStore.Tunnels[id]
	appStore.mu.Unlock()
	if !ok {
		c.Err("start error")
		return nil
	}
	if !tunnelRuntimeActive(id) {
		if err := startTunnelRuntime(t); err != nil {
			log.Printf("tunnel %d start: %v", id, err)
			c.Err("start error")
			return nil
		}
	}
	t.RunStatus = true
	appStore.mu.Lock()
	_ = appStore.saveTunnelRowLocked(t)
	appStore.mu.Unlock()
	c.OKMessage("start success")
	return nil
}

// TunnelController.Stop（0x1839b00）：未在运行 → "stop error"；关闭 socket、RunStatus=false → "stop success"。
func handleTunnelStop(c *Ctx) error {
	id := c.Int("id")
	if !stopTunnelRuntime(id) {
		c.Err("stop error")
		return nil
	}
	appStore.mu.Lock()
	if t, ok := appStore.Tunnels[id]; ok {
		t.RunStatus = false
		_ = appStore.saveTunnelRowLocked(t)
	}
	appStore.mu.Unlock()
	c.OKMessage("stop success")
	return nil
}

// tunnelDeleteOne 删除任务并释放其资源；不存在也按原版回 delete success。
func tunnelDeleteOne(id int) {
	stopTunnelRuntime(id)
	appStore.mu.Lock()
	if t, ok := appStore.Tunnels[id]; ok {
		if tunnelIsSecretMode(t.Mode) {
			tunnelSecretUnregister(t.Password, id)
		}
		delete(appStore.Tunnels, id)
		_ = appStore.delTunnelRowLocked(id)
	}
	appStore.mu.Unlock()
}
