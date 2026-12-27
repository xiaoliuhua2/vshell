package server

import (
	"bufio"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ClientController.Add（0x1822900）+ B5in4l3.AddClient（0x16309c0）/ RgWFXWJg（0x1630b20）。
//
// 作用：让控制端作为 TCP/WS 发起方向一个处于 "listen" 模式的 agent 拨号（Listen/ListenDll 载荷）。
// 流程（130 原版 + 假 listen-agent 逐帧实测）：
//   1. 参数：tp/ip/port/host/vkey/salt/proxy/ebpf；dial 目标 = host（空则 ip:port）。
//   2. 每轮拨号含 3 次尝试（每次 10s deadline，失败间隔 500ms）。
//      ebpf=true 且 tp=tcp 时先建立一次探测连接写 5 字节 66 32 87 88 99 后关闭、等待 500ms，再正常拨号。
//   3. 加密流：key=MD5-hex(salt)，控制端为 Initiator=true。
//   4. 握手（与普通 agent 连接相反顺序的"双握手"）：
//        a) 先写 32B MD5("4.9.3") → 读 1 个版本帧 "4.9.3"；
//        b) 再读 2 个版本帧 → 写 32B MD5("4.9.3") → 读 32B vkey；
//        c) vkey 匹配某客户端（MD5-hex(Client.VerifyKey)）或首轮参数 vkey（MD5-hex(参数 vkey) → 伪客户端只许 conf）
//           → 写 "sucs"，否则写 "vkey" 并失败；读 4B 命令。
//   5. 处理命令：
//        - "conf"（首次注册）：写 1B ack → handleAgentConfSession 注册新客户端并回新 VerifyKey；
//          agent 断开后等待 500ms 再拨下一轮。
//        - "main"：后台跑 handleAgentMain（登记会话、IsConnect=true）。
//        - "chan"/"file"：启动 mux 会话并登记 → 返回 "add success"。
//
// 注：原版对空参数会 panic（HTTP 500）；这里返回错误包络避免崩溃。

func handleClientAdd(c *Ctx) error {
	tp := c.Str("tp")
	ip := c.Str("ip")
	port := c.Int("port")
	host := c.Str("host")
	vkey := c.Str("vkey")
	salt := c.Str("salt")
	proxy := c.Str("proxy")
	ebpf := c.Bool("ebpf")
	if host == "" {
		host = net.JoinHostPort(ip, strconv.Itoa(port))
	}
	if tp != "tcp" && tp != "ws" && tp != "kcp" {
		// 原版此处直接 panic（beego 恢复后 HTTP 500 空响应体；Kali 实测 tp=空/wss 均 500）。
		c.W.WriteHeader(http.StatusInternalServerError)
		return nil
	}
	// 第一轮：conf 注册
	link, err := dialLinkRetry(tp, host, salt, proxy, vkey, ebpf)
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	if link.cmd == "conf" {
		// 外层 conf（130 抓包）：回 1 字节 ack → 读 4B "conf" + JSON 帧 → 注册并回 1B 0x01 + 16B VerifyKey
		// → 控制端立即关闭该连接（不等 agent 断开），500ms 后用新 VerifyKey 拨第二轮 main。
		if _, werr := link.enc.Write([]byte{1}); werr != nil {
			_ = link.enc.Close()
			c.Err(werr.Error())
			return nil
		}
		cmd := make([]byte, 4)
		if _, rerr := io.ReadFull(link.br, cmd); rerr != nil {
			_ = link.enc.Close()
			c.Err(rerr.Error())
			return nil
		}
		if string(cmd) != "conf" {
			_ = link.enc.Close()
			c.Err("unexpected command " + string(cmd))
			return nil
		}
		agentConfRegister(link.enc, link.br, &Listener{}, link.client)
		if ks, ok := link.enc.(*kcpSession); ok {
			ks.waitSndDrained(500 * time.Millisecond)
		}
		_ = link.enc.Close()
		time.Sleep(500 * time.Millisecond)
	} else if link.cmd == "main" {
		go handleAgentMain(link.enc, link.br, &Listener{}, link.client)
	} else if link.cmd == "chan" || link.cmd == "file" {
		startDialMux(link)
		c.OKMessage("add success")
		return nil
	} else {
		_ = link.enc.Close()
	}

	// 第二轮：main
	link2, err := dialLinkRetry(tp, host, salt, proxy, vkey, ebpf)
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	if link2.cmd == "main" {
		go handleAgentMain(link2.enc, link2.br, &Listener{}, link2.client)
	} else if link2.cmd == "chan" || link2.cmd == "file" {
		startDialMux(link2)
		c.OKMessage("add success")
		return nil
	} else {
		_ = link2.enc.Close()
	}

	// 第三轮：chan（mux 会话）
	link3, err := dialLinkRetry(tp, host, salt, proxy, vkey, ebpf)
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	if link3.cmd == "chan" || link3.cmd == "file" {
		startDialMux(link3)
		c.OKMessage("add success")
		return nil
	}
	_ = link3.enc.Close()
	c.Err("unexpected command " + link3.cmd)
	return nil
}

func startDialMux(link *dialedLink) {
	sess := newMuxSession(link.enc, link.br, link.client.Id)
	if !storeClientMux(link.client.Id, sess) {
		_ = link.enc.Close()
		return
	}
	// 找到真实客户端记录（link.client 可能是 conf 时的伪客户端 Id=0；按 vkey 找不到了，
	// 这里用 mux 会话所属连接握手中的客户端；由调用方保证 link.client 是真实记录）。
	setClientConnected(link.client, true)
	go func() {
		<-sess.done
		setClientConnected(link.client, false)
	}()
}

type dialedLink struct {
	enc    net.Conn // tcp/ws: *encConn（encrypted-stream）；kcp: *kcpSession（kcp-go 明文）
	br     *bufio.Reader
	client *Client
	cmd    string
}

func agentHelloDigest() []byte {
	sum := md5.Sum([]byte(agentProtoVersion))
	return []byte(hex.EncodeToString(sum[:]))
}

// dialLinkRetry：3 次尝试，每次 10 秒 IO deadline，失败间隔 500ms。
func dialLinkRetry(tp, host, salt, proxy, paramVkey string, ebpf bool) (*dialedLink, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(500 * time.Millisecond)
		}
		useEbpf := ebpf
		if attempt > 0 && tp == "tcp" {
			// eBPF TCP 探针只发一次：原版探针后 sleep 500ms 直接拨号；实测 eBPF listen 模板收到
			// 5B 探针后会把紧随其后的第一次连接静默丢弃（第二次才放行），而原版每次重试都重发
			// 探针，等于每次重试都重新触发丢弃 → Client.Add 恒超时（130 oracle 同现）。
			// 这里仅首次拨号发探针，后续重试不再重发（此时上一轮超时的拨号即被丢弃的那一次）。
			useEbpf = false
		}
		link, err := dialLinkOnce(tp, host, salt, proxy, paramVkey, useEbpf)
		if err == nil {
			return link, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("connection error")
	}
	return nil, lastErr
}

func dialLinkOnce(tp, host, salt, proxy, paramVkey string, ebpf bool) (*dialedLink, error) {
	if ebpf && tp == "ws" {
		host = host + "/WhO9"
	}
	// ebpf 探测：每次拨号前（tp=tcp）先连一次写 5 字节探针（0x88873266,0x99）后关闭，等 500ms 再真正拨号。
	probedTCP := false
	if ebpf && tp == "tcp" {
		if probe, perr := net.DialTimeout("tcp", host, 10*time.Second); perr == nil {
			_ = probe.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, _ = probe.Write([]byte{0x66, 0x32, 0x87, 0x88, 0x99})
			_ = probe.Close()
		}
		time.Sleep(500 * time.Millisecond)
		probedTCP = true
	}
	var conn net.Conn
	var err error
	var enc net.Conn
	if tp == "kcp" {
		// 原版 tp=kcp：KCP over UDP，Salsa20（key=salt 原文零补齐到 32B），明文协议帧；
		// 130 实测：UDP 载荷 = 8B nonce + Salsa20(FEC 头 8B + KCP 段)，首包为 KCP SYN
		// （conv 随机，payload=MD5("4.9.3") 32B ASCII）。默认 MTU 1400 减去头部 20+8=28 → 1372。
		ks, kerr := dialKCPClient(host, salt, 10*time.Second)
		if kerr != nil {
			return nil, kerr
		}
		conn = ks
		enc = ks
	} else {
		if tp == "ws" {
			conn, err = dialWSProxy(host, proxy, 10*time.Second)
		} else {
			dialTimeout := 10 * time.Second
			if probedTCP {
				// eBPF TCP 探针后首个连接会被模板静默丢弃（见 dialLinkRetry 注释）：
				// 这里用短超时尽快判失败，交给下一次不带探针的重试。
				dialTimeout = 1500 * time.Millisecond
			}
			conn, err = dialTCPProxy(host, proxy, dialTimeout)
		}
		if err != nil {
			return nil, errors.New(normalizeOSError(err.Error()))
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		enc, err = newEncConn(conn, nil, salt, true)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	br := bufio.NewReaderSize(enc, agentFrameMax)
	hello := agentHelloDigest()

	// a) 先写 MD5("4.9.3")，读 1 个版本帧
	if _, err := enc.Write(hello); err != nil {
		_ = enc.Close()
		return nil, err
	}
	ver, err := readProtoFrame(br)
	if err != nil {
		_ = enc.Close()
		return nil, err
	}
	if string(ver) != agentProtoVersion {
		_ = enc.Close()
		return nil, fmt.Errorf("version error")
	}

	// b) 再读 2 个版本帧，写 MD5("4.9.3")，读 32 字节 vkey
	if _, err := readProtoFrame(br); err != nil {
		_ = enc.Close()
		return nil, err
	}
	if _, err := readProtoFrame(br); err != nil {
		_ = enc.Close()
		return nil, err
	}
	if _, err := enc.Write(hello); err != nil {
		_ = enc.Close()
		return nil, err
	}
	key := make([]byte, agentVkeyLen)
	if _, err := io.ReadFull(br, key); err != nil {
		_ = enc.Close()
		return nil, err
	}
	vkey := string(key)
	client := findClientByVkey(vkey)
	if client == nil {
		if md5HexString(paramVkey) == vkey {
			client = &Client{NoDisplay: true}
		} else {
			_, _ = enc.Write([]byte("vkey"))
			_ = enc.Close()
			return nil, errors.New("vkey")
		}
	}
	// 客户端数量限制
	appStore.mu.RLock()
	count := len(appStore.Clients)
	appStore.mu.RUnlock()
	if lim := appCfg.ClientLimit; lim > 0 && count >= lim {
		_, _ = enc.Write([]byte("limi"))
		_ = enc.Close()
		return nil, errors.New("limi")
	}
	if _, err := enc.Write([]byte("sucs")); err != nil {
		_ = enc.Close()
		return nil, err
	}
	cmd := make([]byte, 4)
	if _, err := io.ReadFull(br, cmd); err != nil {
		_ = enc.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return &dialedLink{enc: enc, br: br, client: client, cmd: string(cmd)}, nil
}

// dialTCPProxy 直接拨号或经代理拨号（130 原版实测行为）：
//   - proxy=="" → 直连；
//   - proxy 先过 url.Parse（坏 URL 原样报 parse 错误："127.0.0.1:19061" → first path segment…，
//     ":19011" → missing protocol scheme，"http://%%" → invalid URL escape）；
//   - scheme=="socks5" → SOCKS5（x/net/proxy 语义：无 userinfo 只提供方法 0；有 userinfo 提供 [0,2] 并
//     按 RFC1929 认证；错误用 net.OpError `socks connect tcp proxy->target: err`；默认端口 1080）；
//   - 其它任何 scheme（http/https/foo 以及 socks5h）→ HTTP CONNECT（事实：oracle 对 socks5h/foo 都发 CONNECT）。
//     CONNECT 请求用 Go http.Request.Write 发出（含 User-Agent: Go-http-client/1.1 与
//     Authorization: Basic base64(user:pass)（无凭据时也是 Basic Og==））；非 200 → "Proxy error " + resp.Status。
func dialTCPProxy(host, proxy string, timeout time.Duration) (net.Conn, error) {
	if proxy == "" {
		return net.DialTimeout("tcp", host, timeout)
	}
	u, err := url.Parse(proxy)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "socks5" {
		return dialSocks5(u, host, timeout)
	}
	return dialHTTPConnect(u, host, timeout)
}

// dialSocks5 复刻 x/net/proxy SOCKS5 Dialer 的可观测行为。
func dialSocks5(u *url.URL, target string, timeout time.Duration) (net.Conn, error) {
	proxyAddr := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "1080"
	}
	proxyHostPort := net.JoinHostPort(proxyAddr, port)
	conn, err := net.DialTimeout("tcp", proxyHostPort, timeout)
	if err != nil {
		return nil, &net.OpError{Op: "socks connect", Net: "tcp",
			Source: &socksAddr{net: "tcp", addr: proxyHostPort},
			Addr:   &socksAddr{net: "tcp", addr: target}, Err: err}
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	fail := func(e error) (net.Conn, error) {
		_ = conn.Close()
		return nil, &net.OpError{Op: "socks connect", Net: "tcp",
			Source: &socksAddr{net: "tcp", addr: proxyHostPort},
			Addr:   &socksAddr{net: "tcp", addr: target}, Err: e}
	}
	h, pstr, err := net.SplitHostPort(target)
	if err != nil {
		return fail(err)
	}
	portNum, err := strconv.Atoi(pstr)
	if err != nil {
		return fail(err)
	}
	if portNum < 1 || portNum > 0xffff {
		return fail(errors.New("port number out of range " + pstr))
	}
	// greeting：无 userinfo → [0]；有 userinfo → [0,2]（x/net/proxy AuthMethods 顺序）
	var methods []byte
	var authUser, authPass string
	hasAuth := false
	if u.User != nil {
		authUser = u.User.Username()
		authPass, _ = u.User.Password()
		hasAuth = true
		methods = []byte{0, 2}
	} else {
		methods = []byte{0}
	}
	greet := append([]byte{5, byte(len(methods))}, methods...)
	if _, err := conn.Write(greet); err != nil {
		return fail(err)
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(conn, rep); err != nil {
		return fail(err)
	}
	if rep[0] != 5 {
		return fail(errors.New("unexpected protocol version " + strconv.Itoa(int(rep[0]))))
	}
	if rep[1] == 0xff {
		return fail(errors.New("no acceptable authentication methods"))
	}
	if hasAuth {
		if rep[1] == 2 {
			if len(authUser) == 0 || len(authUser) > 255 || len(authPass) > 255 {
				return fail(errors.New("invalid username/password"))
			}
			ab := []byte{1, byte(len(authUser))}
			ab = append(ab, authUser...)
			ab = append(ab, byte(len(authPass)))
			ab = append(ab, authPass...)
			if _, err := conn.Write(ab); err != nil {
				return fail(err)
			}
			if _, err := io.ReadFull(conn, rep); err != nil {
				return fail(err)
			}
			if rep[0] != 1 {
				return fail(errors.New("invalid username/password version"))
			}
			if rep[1] != 0 {
				return fail(errors.New("username/password authentication failed"))
			}
		}
	}
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(h); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 1)
			req = append(req, ip4...)
		} else if ip6 := ip.To16(); ip6 != nil {
			req = append(req, 4)
			req = append(req, ip6...)
		}
	} else {
		if len(h) > 255 {
			return fail(errors.New("FQDN too long"))
		}
		req = append(req, 3, byte(len(h)))
		req = append(req, []byte(h)...)
	}
	req = append(req, byte(portNum>>8), byte(portNum))
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return fail(err)
	}
	if hdr[0] != 5 {
		return fail(errors.New("unexpected protocol version " + strconv.Itoa(int(hdr[0]))))
	}
	if hdr[1] != 0 {
		return fail(errors.New("unknown error " + socksReplyString(hdr[1])))
	}
	if hdr[2] != 0 {
		return fail(errors.New("non-zero reserved field"))
	}
	var rest int
	switch hdr[3] {
	case 1:
		rest = 4 + 2
	case 4:
		rest = 16 + 2
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return fail(err)
		}
		rest = int(l[0]) + 2
	default:
		return fail(errors.New("unknown address type " + strconv.Itoa(int(hdr[3]))))
	}
	if _, err := io.ReadFull(conn, make([]byte, rest)); err != nil {
		return fail(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func socksReplyString(code byte) string {
	switch code {
	case 0:
		return "succeeded"
	case 1:
		return "general SOCKS server failure"
	case 2:
		return "connection not allowed by ruleset"
	case 3:
		return "network unreachable"
	case 4:
		return "host unreachable"
	case 5:
		return "connection refused"
	case 6:
		return "TTL expired"
	case 7:
		return "command not supported"
	case 8:
		return "address type not supported"
	default:
		return "unknown code: " + strconv.Itoa(int(code))
	}
}

// socksAddr 让 net.OpError 输出与 x/net 一致（"socks connect tcp 127.0.0.1:19013->192.168.5.130:18983: ..."）。
type socksAddr struct {
	net  string
	addr string
}

func (a *socksAddr) Network() string { return a.net }
func (a *socksAddr) String() string  { return a.addr }

// dialHTTPConnect 复刻原版 HTTP 代理 CONNECT 行为（见 dialTCPProxy 注释）。
func dialHTTPConnect(u *url.URL, target string, timeout time.Duration) (net.Conn, error) {
	proxyAddr := u.Host
	if !strings.Contains(proxyAddr, ":") {
		proxyAddr += ":80"
	}
	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	user := ""
	pass := ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	req := &http.Request{
		Method: "CONNECT",
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: http.Header{"Authorization": []string{"Basic " + auth}},
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != 200 {
		_ = conn.Close()
		return nil, errors.New("Proxy error " + resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// dialWSProxy：tp=ws 时按 URL 拨号并完成 WebSocket 握手（101 后直接裸 TCP 密流）。
func dialWSProxy(host, proxy string, timeout time.Duration) (net.Conn, error) {
	return wsDial(host, proxy, timeout)
}
