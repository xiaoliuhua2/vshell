package server

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Tunnel 数据面（130 原版抓包实测）：
//
// 当本地隧道端口收到连接/数据报时，在客户端（t.Client）的 chan mux 会话上开流并发信封：
//   {"ConnType":"<tcp|udp>","Host":"<Target>","LocalProxy":<bool>,"RemoteAddr":"<对端地址>",
//    "Req":{"Pass":"","Type":"","File":null,"Z1":"","Z2":"","Z3":"","Z4":"","Z5":""},
//    "Option":{"Timeout":5000000000}}
// 随后流为原始字节流（与 terminal/screen 相同，无长度前缀）。
//
// 各模式服务端行为：
//   - tcp：accept → 开流（ConnType=tcp, Host=Target）→ 双向转发；
//   - udp：按对端地址(ip:port)维持一条流（ConnType=udp, Host=Target）；每个数据报 → 一块原始写；
//          agent 回复的每个 DATA 块 → 一个 UDP 数据报回给该对端；
//   - socks5：服务端本地实现 SOCKS5 握手（有 Username/Password 时强制方法 2 用户名密码认证，
//          否则方法 0 免认证）；CONNECT 成功后回本端监听地址；再开 tcp 流 Host=请求目标；
//   - http：服务端本地实现 HTTP 代理：
//          CONNECT → 回 "HTTP/1.1 200 Connection established\r\n\r\n"，开 tcp 流 Host=CONNECT 目标；
//          普通代理请求 → 若配置了账号密码则校验 Basic（Proxy-Authorization 或 Authorization），
//          失败回固定 401 文本；成功后开 tcp 流 Host=URL host[:port]，把原始请求头字节原样转发；
//   - secret / p2p：不监听本地端口（仅登记密钥与控制面状态，数据面走 p2pm 命令，未还原）。

type tunnelUDPSession struct {
	st     *muxStream
	direct net.Conn
	addr   *net.UDPAddr
}

// buildTunnelEnvelope 构造隧道流首包 JSON（字段顺序与通用信封一致，Req 全空）。
func buildTunnelEnvelope(connType, host string, localProxy bool, remoteAddr string) ([]byte, error) {
	msg := fileReqEnvelope{
		ConnType:   connType,
		Host:       host,
		LocalProxy: localProxy,
		RemoteAddr: remoteAddr,
		Req:        fileReqInner{File: nil},
		Option:     fileReqOption{Timeout: fileRPCTimeoutNs},
	}
	return json.Marshal(&msg)
}

func tunnelTargetHost(t *Tunnel) string {
	return nextTargetRoundRobin(t)
}

func tunnelLocalProxy(t *Tunnel) bool {
	return t.Target != nil && t.Target.LocalProxy
}

// openTunnelStream 在隧道所属客户端的 mux 会话上开流并发首包，返回原始流。
func openTunnelStream(t *Tunnel, connType, host, remoteAddr string) (*muxStream, error) {
	if err := ipLimitCheck(remoteAddr); err != nil {
		return nil, err
	}
	if t.Client == nil {
		return nil, errMuxConn
	}
	sess, err := muxSessionForID(t.Client.Id)
	if err != nil {
		return nil, err
	}
	st, err := sess.openStream()
	if err != nil {
		return nil, err
	}
	env, err := buildTunnelEnvelope(connType, host, tunnelLocalProxy(t), remoteAddr)
	if err != nil {
		st.closeStream()
		return nil, err
	}
	if err := st.writeMessage(env); err != nil {
		st.closeStream()
		return nil, err
	}
	return st, nil
}

// openTunnelData 打开隧道数据通道（复刻 SendLinkInfo 两个分支）：
//   - LocalProxy=true → 服务端直接 net.Dial("tcp", host)（Link.LocalProxy 分支；130 实测 tcp 隧道直连目标、不经 agent）；
//   - 否则 → 客户端 mux 开流并发 Link JSON。
func openTunnelData(t *Tunnel, connType, host, remote string) (*muxStream, net.Conn, error) {
	if maxConnExceeded(t) {
		return nil, nil, errors.New("max connection limit reached")
	}
	if tunnelLocalProxy(t) {
		dst, err := net.DialTimeout("tcp", host, 10*time.Second)
		if err != nil {
			return nil, nil, err
		}
		return nil, dst, nil
	}
	st, err := openTunnelStream(t, connType, host, remote)
	return st, nil, err
}

func handleTunnelAccept(a *activeTunnel, conn net.Conn) {
	t := a.t
	if t == nil {
		_ = conn.Close()
		return
	}
	switch t.Mode {
	case "tcp":
		handleTunnelTCP(a, conn)
	case "http":
		handleTunnelHTTP(a, conn)
	case "socks5":
		handleTunnelSocks5(a, conn)
	default:
		_ = conn.Close()
	}
}

func handleTunnelTCP(a *activeTunnel, conn net.Conn) {
	t := a.t
	remote := conn.RemoteAddr().String()
	st, direct, err := openTunnelData(t, "tcp", tunnelTargetHost(t), remote)
	if err != nil {
		_ = conn.Close()
		return
	}
	if direct != nil {
		relayDirectLink(t, conn, nil, direct)
		return
	}
	relayTunnelConn(t, conn, nil, st)
}

// relayTunnelConn 双向转发：客户端 TCP ↔ mux 原始流。
// 客户端 EOF → 关闭流（FIN）；流 EOF/出错 → 关闭客户端连接。
func relayTunnelConn(t *Tunnel, conn net.Conn, br *bufio.Reader, st *muxStream) {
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
				if werr := st.writeRawStream(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		st.closeStream()
	}()
	go func() {
		defer wg.Done()
		for {
			chunk, err := st.readRawChunk()
			if err != nil {
				break
			}
			if addTunnelFlow(t, 0, int64(len(chunk))) {
				break
			}
			limitRate(rateKey, rateKB, len(chunk))
			if _, werr := conn.Write(chunk); werr != nil {
				break
			}
		}
		_ = conn.Close()
	}()
	wg.Wait()
	_ = conn.Close()
}

// ---------------- HTTP 代理 ----------------

const httpProxy401 = "HTTP/1.1 401 Unauthorized\nContent-Type: text/plain; charset=utf-8\nWWW-Authenticate: Basic realm=\"easyProxy\"\n\n401 Unauthorized"

func handleTunnelHTTP(a *activeTunnel, conn net.Conn) {
	t := a.t
	br := bufio.NewReader(conn)
	// 读原始请求头直到 \r\n\r\n（保留原始字节用于转发）
	var raw bytes.Buffer
	for {
		b, err := br.ReadByte()
		if err != nil {
			_ = conn.Close()
			return
		}
		raw.WriteByte(b)
		if raw.Len() > 64*1024 {
			_ = conn.Close()
			return
		}
		if raw.Len() >= 4 && bytes.HasSuffix(raw.Bytes(), []byte("\r\n\r\n")) {
			break
		}
	}
	head := raw.Bytes()
	lines := strings.Split(string(head[:len(head)-4]), "\r\n")
	if len(lines) == 0 {
		_ = conn.Close()
		return
	}
	parts := strings.SplitN(lines[0], " ", 3)
	if len(parts) < 3 {
		_ = conn.Close()
		return
	}
	method, target := parts[0], parts[1]
	headers := map[string]string{}
	for _, l := range lines[1:] {
		if i := strings.Index(l, ":"); i > 0 {
			headers[strings.ToLower(strings.TrimSpace(l[:i]))] = strings.TrimSpace(l[i+1:])
		}
	}
	remote := conn.RemoteAddr().String()

	// 认证检查：配置了账号密码时必须提供正确 Basic（Proxy-Authorization 或 Authorization）。
	authOK := func() bool {
		if t.Username == "" && t.Password == "" {
			return true
		}
		for _, k := range []string{"proxy-authorization", "authorization"} {
			if v, exists := headers[k]; exists && strings.HasPrefix(v, "Basic ") {
				if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v[6:])); err == nil {
					if string(dec) == t.Username+":"+t.Password {
						return true
					}
				}
			}
		}
		return false
	}

	if strings.EqualFold(method, "CONNECT") {
		// 原版实测：先无条件回 200 Connection established，再校验认证；失败接 401 文本并关闭。
		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
			_ = conn.Close()
			return
		}
		if !authOK() {
			_, _ = conn.Write([]byte(httpProxy401))
			_ = conn.Close()
			return
		}
		st, direct, err := openTunnelData(t, "tcp", target, remote)
		if err != nil {
			_ = conn.Close()
			return
		}
		if direct != nil {
			relayDirectLink(t, conn, br, direct)
			return
		}
		relayTunnelConn(t, conn, br, st)
		return
	}

	// 普通代理请求：配置了账号密码则校验 Basic
	if !authOK() {
		_, _ = conn.Write([]byte(httpProxy401))
		_ = conn.Close()
		return
	}

	// 目标地址：绝对 URL 的 host（缺省 80/443），否则 Host 头
	hostport := ""
	if u, err := parseProxyTarget(target); err == nil && u != "" {
		hostport = u
	} else if h := headers["host"]; h != "" {
		hostport = h
		if !strings.Contains(hostport, ":") {
			hostport = net.JoinHostPort(hostport, "80")
		}
	}
	if hostport == "" {
		_, _ = conn.Write([]byte(httpProxy401))
		_ = conn.Close()
		return
	}
	st, direct, err := openTunnelData(t, "tcp", hostport, remote)
	if err != nil {
		_ = conn.Close()
		return
	}
	if direct != nil {
		if _, werr := direct.Write(head); werr != nil {
			_ = direct.Close()
			_ = conn.Close()
			return
		}
		relayDirectLink(t, conn, br, direct)
		return
	}
	if werr := st.writeRawStream(head); werr != nil {
		st.closeStream()
		_ = conn.Close()
		return
	}
	relayTunnelConn(t, conn, br, st)
}

// parseProxyTarget 解析 http://host[:port]/... 或 https://... 返回 host:port（缺省端口补全）。
func parseProxyTarget(target string) (string, error) {
	low := strings.ToLower(target)
	var rest, defPort string
	switch {
	case strings.HasPrefix(low, "http://"):
		rest, defPort = target[7:], "80"
	case strings.HasPrefix(low, "https://"):
		rest, defPort = target[8:], "443"
	default:
		return "", errors.New("not absolute url")
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if rest == "" {
		return "", errors.New("empty host")
	}
	if !strings.Contains(rest, ":") {
		rest = net.JoinHostPort(rest, defPort)
	}
	return rest, nil
}

// ---------------- SOCKS5 ----------------

func handleTunnelSocks5(a *activeTunnel, conn net.Conn) {
	t := a.t
	remote := conn.RemoteAddr().String()
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()
	//  greeting: VER NMETHODS METHODS...
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	has := func(m byte) bool {
		for _, x := range methods {
			if x == m {
				return true
			}
		}
		return false
	}
	needAuth := t.Username != "" || t.Password != ""
	if needAuth {
		// 原版实测：配置账号密码时无视客户端方法列表，直接回 [5,2]（选择用户名密码方式）
		if _, err := conn.Write([]byte{5, 2}); err != nil {
			return
		}
		// RFC1929 子协商：VER=1 ULEN USER PLEN PASS
		var vh [2]byte
		if _, err := io.ReadFull(conn, vh[:]); err != nil || vh[0] != 1 {
			return
		}
		user := make([]byte, int(vh[1]))
		if _, err := io.ReadFull(conn, user); err != nil {
			return
		}
		var pl [1]byte
		if _, err := io.ReadFull(conn, pl[:]); err != nil {
			return
		}
		pass := make([]byte, int(pl[0]))
		if _, err := io.ReadFull(conn, pass); err != nil {
			return
		}
		if string(user) != t.Username || string(pass) != t.Password {
			_, _ = conn.Write([]byte{1, 1})
			return
		}
		if _, err := conn.Write([]byte{1, 0}); err != nil {
			return
		}
	} else {
		if !has(0) {
			_, _ = conn.Write([]byte{5, 0xff})
			return
		}
		if _, err := conn.Write([]byte{5, 0}); err != nil {
			return
		}
	}
	// 请求：VER CMD RSV ATYP ADDR PORT
	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 5 {
		return
	}
	host, err := readSocksAddr(conn, req[3])
	if err != nil {
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(conn, pb[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb[:]))
	reply := func(rep byte) {
		// 请求失败回复：BND 0.0.0.0:0
		_, _ = conn.Write([]byte{5, rep, 0, 1, 0, 0, 0, 0, 0, 0})
	}
	if req[1] != 1 { // 仅 CONNECT
		reply(7)
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	st, direct, err := openTunnelData(t, "tcp", target, remote)
	if err != nil {
		reply(5)
		return
	}
	// 成功回复：BND = 本地连接地址（原版实测为本端监听地址）
	bndIP := net.IPv4(0, 0, 0, 0).To4()
	bndPort := 0
	if la, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		if ip4 := la.IP.To4(); ip4 != nil {
			bndIP = ip4
		}
		bndPort = la.Port
	}
	rep := []byte{5, 0, 0, 1, bndIP[0], bndIP[1], bndIP[2], bndIP[3], byte(bndPort >> 8), byte(bndPort)}
	if _, err := conn.Write(rep); err != nil {
		if st != nil {
			st.closeStream()
		}
		if direct != nil {
			_ = direct.Close()
		}
		return
	}
	c := conn
	conn = nil // 交给 relay 关闭
	if direct != nil {
		relayDirectLink(t, c, nil, direct)
		return
	}
	relayTunnelConn(t, c, nil, st)
}

func readSocksAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 1:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		return net.IP(b[:]).String(), nil
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return string(b), nil
	case 4:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		return net.IP(b[:]).String(), nil
	}
	return "", errors.New("bad atyp")
}

// ---------------- UDP ----------------

func tunnelUDPLoop(a *activeTunnel) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := a.pc.ReadFrom(buf)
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
		udp, ok := addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		key := addr.String()
		a.udpMu.Lock()
		sess := a.udpSess[key]
		if sess == nil {
			st, direct, oerr := openTunnelData(a.t, "udp", tunnelTargetHost(a.t), key)
			if oerr != nil {
				a.udpMu.Unlock()
				continue
			}
			sess = &tunnelUDPSession{st: st, direct: direct, addr: udp}
			a.udpSess[key] = sess
			go tunnelUDPReader(a, key, sess)
		}
		a.udpMu.Unlock()
		data := make([]byte, n)
		copy(data, buf[:n])
		if addTunnelFlow(a.t, int64(len(data)), 0) {
			continue
		}
		if sess.st != nil {
			_ = sess.st.writeRawStream(data)
		} else if sess.direct != nil {
			_, _ = sess.direct.Write(data)
		}
	}
}

func tunnelUDPReader(a *activeTunnel, key string, sess *tunnelUDPSession) {
	for {
		var chunk []byte
		var err error
		if sess.st != nil {
			chunk, err = sess.st.readRawChunk()
		} else {
			buf := make([]byte, 65535)
			var n int
			n, err = sess.direct.Read(buf)
			if n > 0 {
				chunk = buf[:n]
			}
		}
		if err != nil {
			break
		}
		if len(chunk) > 0 {
			_ = addTunnelFlow(a.t, 0, int64(len(chunk)))
			_, _ = a.pc.WriteTo(chunk, sess.addr)
		}
	}
	a.udpMu.Lock()
	if cur, ok := a.udpSess[key]; ok && cur == sess {
		delete(a.udpSess, key)
	}
	a.udpMu.Unlock()
}
