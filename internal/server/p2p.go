package server

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// p2p / secret 隧道数据面（B5in4l3 会话表、p2pm/sert 命令、rgst + ip_limit）。
//
// 依据 130 原版实测 + 反汇编/反编译：
//   - B5in4l3.ESt1xw7（sync.Map，key=clientID）保存每客户端会话值 *ABErbBLoq9_：
//     chanMux、conn（最近一次 main/chan 连接，原版同字段先由 main 写、再由 chan 覆盖）、fileMux；
//   - 命令 `sert` + 32 字节 md5hex(Password)：
//     GetTaskByMd5Password 查隧道（不限制 Mode，匹配 md5hex(t.Password)）→ 无此 task 或 task.Status==false
//     → 记录日志并关闭连接；否则起协程执行 DealClient(conn, task.Client, "tcp", task.TargetStr, ...)：
//       · target.LocalProxy=true → 服务端直接 net.Dial("tcp", target) 后与客户端原始字节对拷；
//       · 否则 SendLinkInfo(task.Client.Id, link, task)：取该客户端 chan/file mux → 开一个 mux 流 →
//         写 Link JSON（{"ConnType":"tcp","Host":<target>,"LocalProxy":false,"RemoteAddr":<调用方地址>,
//         "Req":{全空},"Option":{"Timeout":5000000000}}）→ 双向转发；
//         客户端不在线/无 mux → 关闭连接；
//   - 命令 `p2pm` + 32 字节 md5hex(Password)：
//     查隧道（同上，不限制 Mode）→ 取会话 → 向会话 conn 依次写：
//       原始 4 字节 "udpc"、LenContent("<p2p_ip>:<p2p_port>")、LenContent(收到的32字节)；
//     并向 p2pm 调用方写 LenContent("<p2p_ip>:<p2p_port>")；
//     找不到隧道/客户端不在线时不回包、不断连（与 130 实测一致：调用方阻塞读超时）。
//   - 命令 `rgst` + int32 hours：把 (RemoteAddr 的 IP → now + hours*time.Hour) 记入全局表；
//     ip_limit 配置启用时，SendLinkInfo 校验 Link.RemoteAddr 的 IP 必须在表内且未过期，
//     否则分别报 "The ip %s is not in the validation list" / "The validity of the ip %s has expired"。

type agentSession struct {
	conn    net.Conn
	chanMux *muxSession
	fileMux *muxSession
}

var agentSessions = struct {
	mu sync.Mutex
	m  map[int]*agentSession
}{m: map[int]*agentSession{}}

var ipLimitMap sync.Map // string(ip) -> time.Time

func getOrCreateAgentSession(id int) *agentSession {
	agentSessions.mu.Lock()
	defer agentSessions.mu.Unlock()
	s := agentSessions.m[id]
	if s == nil {
		s = &agentSession{}
		agentSessions.m[id] = s
	}
	return s
}

func getAgentSession(id int) *agentSession {
	agentSessions.mu.Lock()
	defer agentSessions.mu.Unlock()
	return agentSessions.m[id]
}

// agentSessionSetConn 对应 main/chan 分支对会话 conn 字段的覆写。
func agentSessionSetConn(id int, conn net.Conn) {
	s := getOrCreateAgentSession(id)
	agentSessions.mu.Lock()
	s.conn = conn
	agentSessions.mu.Unlock()
}

func agentSessionSetChanMux(id int, conn net.Conn, mux *muxSession) {
	s := getOrCreateAgentSession(id)
	agentSessions.mu.Lock()
	s.conn = conn
	s.chanMux = mux
	agentSessions.mu.Unlock()
}

func agentSessionSetFileMux(id int, mux *muxSession) {
	s := getOrCreateAgentSession(id)
	agentSessions.mu.Lock()
	s.fileMux = mux
	agentSessions.mu.Unlock()
}

// deleteAgentSession 在 DelProcess/DelClient 时清理会话表。
func deleteAgentSession(id int) {
	agentSessions.mu.Lock()
	delete(agentSessions.m, id)
	agentSessions.mu.Unlock()
}

// ipLimitCheck 复刻 SendLinkInfo 的 ip_limit 校验（config "ip_limit" 为 1/true 时启用）。
func ipLimitCheck(remoteAddr string) error {
	if appCfg == nil || !appCfg.IPLimit {
		return nil
	}
	ip := remoteAddr
	if i := strings.Index(remoteAddr, ":"); i > 0 {
		ip = remoteAddr[:i]
	}
	v, ok := ipLimitMap.Load(ip)
	if !ok {
		return fmt.Errorf("The ip %s is not in the validation list", ip)
	}
	if time.Now().After(v.(time.Time)) {
		return fmt.Errorf("The validity of the ip %s has expired", ip)
	}
	return nil
}

// findTunnelByMd5Password 复刻 KJhIzkYpogY.GetTaskByMd5Password：遍历全部隧道（不限 Mode），
// 返回第一个 md5hex(Password)==s 的隧道。
func findTunnelByMd5Password(s string) *Tunnel {
	appStore.mu.RLock()
	defer appStore.mu.RUnlock()
	for _, t := range appStore.Tunnels {
		if t != nil && md5HexString(t.Password) == s {
			return t
		}
	}
	return nil
}

func p2pAddrString() string {
	if appCfg == nil {
		return ":"
	}
	return appCfg.P2PIP + ":" + appCfg.P2PPort
}

// writeLenContentOne 写 [u32 LE 长度][内容]（合并成一次 Write，与原版一致：加密流里为一个帧）。
func writeLenContentOne(w io.Writer, data []byte) error {
	buf := make([]byte, 4+len(data))
	binary.LittleEndian.PutUint32(buf[:4], uint32(len(data)))
	copy(buf[4:], data)
	_, err := w.Write(buf)
	return err
}

// waitConnClose 在命令处理结束后保持连接打开直到对端关闭（原版 p2pm 返回后连接不主动关闭）。
func waitConnClose(br *bufio.Reader) {
	_, _ = io.Copy(io.Discard, br)
}

// handleAgentP2PM 处理 p2pm 命令（32 字节 md5hex(password)）。
func handleAgentP2PM(conn net.Conn, br *bufio.Reader, l *Listener, client *Client) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(br, buf); err != nil {
		return
	}
	key := string(buf)
	task := findTunnelByMd5Password(key)
	if task == nil {
		log.Printf("listener %d: p2pm key %s not found", l.Id, key)
		waitConnClose(br)
		return
	}
	var sess *agentSession
	if task.Client != nil {
		sess = getAgentSession(task.Client.Id)
	}
	if sess == nil || sess.conn == nil {
		// 原版：sync.Map.Load 失败直接 return（不回包）
		waitConnClose(br)
		return
	}
	addr := p2pAddrString()
	agentSessions.mu.Lock()
	tconn := sess.conn
	agentSessions.mu.Unlock()
	if tconn != nil {
		_, _ = tconn.Write([]byte("udpc"))
		_ = writeLenContentOne(tconn, []byte(addr))
		_ = writeLenContentOne(tconn, buf)
	}
	_ = writeLenContentOne(conn, []byte(addr))
	waitConnClose(br)
}

// handleAgentSert 处理 sert 命令（32 字节 md5hex(password)）：匹配隧道后直接把该连接
// 当作隧道数据连接转发到隧道目标（等价 DealClient → SendLinkInfo）。
func handleAgentSert(conn net.Conn, br *bufio.Reader, l *Listener, client *Client) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(br, buf); err != nil {
		return
	}
	key := string(buf)
	task := findTunnelByMd5Password(key)
	if task == nil {
		log.Printf("This key %s cannot be processed", key)
		_ = conn.Close()
		return
	}
	if !task.Status {
		log.Printf("task %d status error", task.Id)
		_ = conn.Close()
		return
	}
	log.Printf("New secret connection, addr %s key %s", conn.RemoteAddr(), key)
	dealSecretConn(conn, br, l, task)
}

// dealSecretConn 复刻 Jm0YeE.(*ZyAaNAF00w).DealClient 的 tcp 分支：
// 构造 Link（ConnType=tcp, Host=TargetStr, LocalProxy=Target.LocalProxy, RemoteAddr=调用方地址）→
// SendLinkInfo（LocalProxy 直连 / 否则走客户端 chan mux）→ 双向转发。
func dealSecretConn(conn net.Conn, br *bufio.Reader, l *Listener, task *Tunnel) {
	remote := conn.RemoteAddr().String()
	host := tunnelTargetHost(task)
	localProxy := tunnelLocalProxy(task)
	if localProxy {
		dst, err := net.DialTimeout("tcp", host, 10*time.Second)
		if err != nil {
			log.Printf("task %d local proxy dial %s: %v", task.Id, host, err)
			_ = conn.Close()
			return
		}
		relayDirectLink(task, conn, br, dst)
		return
	}
	if err := ipLimitCheck(remote); err != nil {
		log.Printf("task %d: %v", task.Id, err)
		_ = conn.Close()
		return
	}
	if task.Client == nil {
		log.Printf("the client 0 is not connect")
		_ = conn.Close()
		return
	}
	sess := getAgentSession(task.Client.Id)
	if sess == nil {
		log.Printf("the client %d is not connect", task.Client.Id)
		_ = conn.Close()
		return
	}
	agentSessions.mu.Lock()
	var mux *muxSession
	if task.Mode == "file" {
		mux = sess.fileMux
	} else {
		mux = sess.chanMux
	}
	agentSessions.mu.Unlock()
	if mux == nil || mux.isClosed() {
		log.Printf("the client connect error")
		_ = conn.Close()
		return
	}
	st, err := mux.openStream()
	if err != nil {
		log.Printf("new connect error ,the target %s refuse to connect", host)
		_ = conn.Close()
		return
	}
	env, err := buildTunnelEnvelope("tcp", host, false, remote)
	if err != nil {
		st.closeStream()
		_ = conn.Close()
		return
	}
	if err := st.writeMessage(env); err != nil {
		st.closeStream()
		_ = conn.Close()
		return
	}
	relayTunnelConn(task, conn, br, st)
}

// relayDirectLink 双向转发：本地连接 ↔ 直连目标连接（LocalProxy 分支）。
func relayDirectLink(t *Tunnel, conn net.Conn, br *bufio.Reader, dst net.Conn) {
	unt := trackNowConn(t)
	defer unt()
	rateKey, rateKB := clientRateKB(t)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		var r io.Reader = conn
		if br != nil {
			r = br
		}
		buf := make([]byte, 32*1024)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				if addTunnelFlow(t, int64(n), 0) {
					break
				}
				limitRate(rateKey, rateKB, n)
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, err := dst.Read(buf)
			if n > 0 {
				if addTunnelFlow(t, 0, int64(n)) {
					break
				}
				limitRate(rateKey, rateKB, n)
				if _, werr := conn.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			_ = conn.Close()
		}
	}()
	wg.Wait()
	_ = dst.Close()
	_ = conn.Close()
}
