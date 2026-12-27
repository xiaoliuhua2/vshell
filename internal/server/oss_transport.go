package server

// OSS 隧道传输层（原版 fDwEYT6.ZAPpbWbRt / 0x1535f80 → ffkBBv2V.ZceTKDs0A / 0x1532e60 →
// ffkBBv2V.AakYNEjw55（虚拟 PacketConn）→ 0x1211ec0 KCP 监听）。
//
// 结构（与原版对应）：
//   - 无本地监听端口；通过用户配置的 OSS/HTTP 对象存储（Listener.OssUrl）以「对象文件」收发 KCP 报文。
//   - 对象命名：<md5hex(key)> + "w.jpg"（客户端→服务端）与 + "r.jpg"（服务端→客户端）；
//     key 为客户端在握手时声明的字符串（如 "ip:port"），握手固定 key = "logo"。
//   - 握手（ReadHandshakeLoop 0x1534060）：服务端每 ping*10 ms（100ms）DeleteCache("logo") → 等待 →
//     Read("logo")（GET logow.jpg）；读到内容后校验 net.SplitHostPort 格式，注册客户端 key 到会话表，
//     并 Write("logo" 地址, body+"|sso|ok")（PUT logor.jpg）。客户端轮询 logor.jpg 得到 ack。
//   - 数据（ReadLoop 0x15343c0）：每 ping*10 ms 遍历已注册客户端 key，Read(key)（GET keyw.jpg）；读到新数据
//     则投递到 ReadFrom 通道并清零计数，读失败则计数 +1，超过 DisconnectTimeout*pollMs 则移除会话。
//   - WriteTo（0x1533580）：对 addr.String() 对应的 key 做 PUT keyr.jpg，外层 1s 超时（超时返 "write timeout"）。
//   - Read 对同一 key 返回与上次完全相同的内容时按错误 "same packet" 处理（对象未删时的去重）。
//   - KCP 层：block = AES-256(md5hex(EncryptSalt))（与 kcp 模式相同），dataShards/parityShards = 0/0（无 FEC），
//     accept 后参数（BhVjJZnLeo 0x153a9e0）：stream=1、WndSize(1024,1024)、NoDelay(0,10,0,1)、ACKNoDelay=1、
//     WriteDelay=1、MTU 默认（1400）。KCP 之上是明文协议握手（handleListenerConn 对 oss 不套 encrypted-stream）。

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"time"
)

const (
	ossHandshakeKey     = "logo"
	ossWriteTimeout     = time.Second // Aak +0x68 = 1e9 ns（WriteTo 外层超时）
	ossMaxBodySize      = 10 << 20    // fasthttp MaxResponseBodySize 0xa00000
	ossSamePacketErrMsg = "same packet"
)

var (
	errOSSClosed       = errors.New("oss connection closed")
	errOSSWriteTimeout = errors.New("write timeout")
	errOSSSamePacket   = errors.New("same packet")
)

// ossAddr 对应原版 ffkBBv2V.K9xZ27（{Network:"oss", String:key}，作为 net.Addr）。
type ossAddr struct {
	key string
}

func (a ossAddr) Network() string { return "oss" }
func (a ossAddr) String() string  { return a.key }

// ossPacket 对应原版 ffkBBv2V.jjsCwaM0L（{data []byte; addr net.Addr}）。
type ossPacket struct {
	data []byte
	addr net.Addr
}

// ossHTTPClient 对应原版 ffkBBv2V.VN60125：带内容去重缓存的 OSS 对象 HTTP 读写。
type ossHTTPClient struct {
	base  string // OssUrl（去掉尾部 / 后作为前缀）
	http  *http.Client
	mu    sync.Mutex
	cache map[string][]byte // x_DHhSf：上次读到的 body，用于 "same packet" 去重
}

func newOSSHTTPClient(baseURL string) *ossHTTPClient {
	tr := &http.Transport{
		Proxy: nil, // fasthttp 默认不走环境代理；与原版一致直连
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second, // 0x40 = 10s
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:        300, // 0x38 = 300
		MaxIdleConnsPerHost: 300,
		IdleConnTimeout:     600 * time.Second, // 0x48 = 600s
		// fasthttp 语义：单请求读/写超时 30s（0x68/0x70）
		ResponseHeaderTimeout: 30 * time.Second,
		DisableCompression:    true,
	}
	return &ossHTTPClient{
		base:  strings.TrimRight(baseURL, "/"),
		http:  &http.Client{Transport: tr},
		cache: make(map[string][]byte),
	}
}

func (c *ossHTTPClient) objectURL(key, suffix string) string {
	sum := md5.Sum([]byte(key))
	return c.base + "/" + hex.EncodeToString(sum[:]) + suffix
}

// Read 复刻 VN60125.Read（0x1531820）：GET <md5(key)>w.jpg；非 200 → 错误；与上次内容相同 →
// "same packet" 错误；否则缓存并返回副本。
func (c *ossHTTPClient) Read(key string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, c.objectURL(key, "w.jpg"), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "fasthttp")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, ossMaxBodySize))
		return nil, errors.New("status " + resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, ossMaxBodySize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > ossMaxBodySize {
		return nil, errors.New("body too large")
	}
	c.mu.Lock()
	prev, ok := c.cache[key]
	same := ok && bytes.Equal(prev, body)
	if !same {
		cp := make([]byte, len(body))
		copy(cp, body)
		c.cache[key] = cp
	}
	c.mu.Unlock()
	if same {
		return nil, errOSSSamePacket
	}
	out := make([]byte, len(body))
	copy(out, body)
	return out, nil
}

// Write 复刻 VN60125.Write（0x15320c0）：PUT <md5(addr.String())>r.jpg，body=数据，
// Content-Type: application/octet-stream；仅 200 算成功。
func (c *ossHTTPClient) Write(addr net.Addr, data []byte) error {
	req, err := http.NewRequest(http.MethodPut, c.objectURL(addr.String(), "r.jpg"), bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "fasthttp")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.ContentLength = int64(len(data))
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return errors.New("status " + resp.Status)
	}
	return nil
}

// DeleteCache 复刻 VN60125.DeleteCache（0x15327a0）：DELETE 该 key 的 r.jpg 与 w.jpg 两个对象。
func (c *ossHTTPClient) DeleteCache(key string) {
	for _, suffix := range []string{"r.jpg", "w.jpg"} {
		req, err := http.NewRequest(http.MethodDelete, c.objectURL(key, suffix), nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "fasthttp")
		resp, err := c.http.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
		}
	}
}

// ossSession 是会话表（Aak +0x40 map[string]dz4hENTzbs）的值。
type ossSession struct {
	addr  string
	count int // 连续读取失败次数（对应 dz4hENTzbs.xQl5AP）
}

// ossConn 对应原版 ffkBBv2V.AakYNEjw55（虚拟 PacketConn，interface itab 0x1db53ba8）。
type ossConn struct {
	url   string // OssUrl 原文（LocalAddr 的 String）
	cli   *ossHTTPClient
	local net.Addr

	in     chan ossPacket // +0x58 chan jjsCwaM0L（原版容量 0xffff）
	closed chan struct{}  // +0x90
	isOff  bool           // +0x98
	once   sync.Once

	readMu  sync.Mutex // +0x48
	writeMu sync.Mutex // +0x50

	sessMu   sync.Mutex
	sessions map[string]*ossSession // +0x40

	pingInterval time.Duration // +0x20（秒）
	pollInterval time.Duration // +0x88 * ms = ping*10 ms
	timeout      time.Duration // +0x70（DisconnectTimeout，秒）
	writeTimeout time.Duration // +0x68 = 1s
	tickLimit    int           // DisconnectTimeout * ping*10（与 0x15345b8 一致）

	outQ    chan ossOutItem // 有序下行发送队列（避免并发/背靠背覆盖单槽 r.jpg 对象）
	outPace time.Duration   // 两次 PUT 之间的最小间隔（>= 客户端轮询间隔）
}

type ossOutItem struct {
	key  string
	data []byte
}

func (c *ossConn) sendLoop() {
	var lastPut time.Time
	for {
		var it ossOutItem
		select {
		case <-c.closed:
			return
		case it = <-c.outQ:
		}
		// 单槽对象覆盖前保证上一帧已被客户端轮询窗口覆盖（按轮询间隔节流），防止客户端漏读丢 KCP 帧
		gap := c.outPace - time.Since(lastPut)
		if gap > 0 {
			select {
			case <-time.After(gap):
			case <-c.closed:
				return
			}
		}
		_ = c.cli.Write(ossAddr{key: it.key}, it.data)
		lastPut = time.Now()
	}
}

func newOSSConn(l *Listener) *ossConn {
	ping := l.PingInterval
	if ping <= 0 {
		ping = 10
	}
	timeout := l.DisconnectTimeout
	if timeout <= 0 {
		timeout = 30
	}
	cli := newOSSHTTPClient(l.OssUrl)
	addr := ossAddr{key: "oss:" + l.OssUrl}
	poll := time.Duration(ping*10) * time.Millisecond
	pace := poll
	if pace < 30*time.Millisecond {
		pace = 30 * time.Millisecond
	}
	c := &ossConn{
		url:          l.OssUrl,
		cli:          cli,
		local:        addr,
		in:           make(chan ossPacket, 65535),
		closed:       make(chan struct{}),
		sessions:     make(map[string]*ossSession),
		pingInterval: time.Duration(ping) * time.Second,
		pollInterval: poll,
		timeout:      time.Duration(timeout) * time.Second,
		writeTimeout: ossWriteTimeout,
		tickLimit:    timeout * ping * 10,
		outQ:         make(chan ossOutItem, 2048),
		outPace:      pace,
	}
	go c.sendLoop()
	return c
}

// ReadFrom 复刻 0x15330e0：从入站通道取包；关闭后返回错误。
func (c *ossConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.isOff {
		return 0, nil, errOSSClosed
	}
	select {
	case pkt := <-c.in:
		n := copy(p, pkt.data)
		return n, pkt.addr, nil
	case <-c.closed:
		return 0, nil, errOSSClosed
	}
}

// WriteTo：将下行 KCP 帧投入有序发送队列即返回（真正的非阻塞异步 PacketConn 语义）。
// 由 sendLoop 单 worker 顺序 PUT 到对应 r.jpg 对象并按 outPace 节流，消除乱序与单槽覆盖丢帧。
func (c *ossConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.isOff {
		return 0, errOSSClosed
	}
	data := make([]byte, len(p))
	copy(data, p)
	it := ossOutItem{key: addr.String(), data: data}
	select {
	case c.outQ <- it:
		return len(p), nil
	case <-c.closed:
		return 0, errOSSClosed
	default:
		// 队列满时最多等待 writeTimeout（默认 1s）
		t := time.NewTimer(c.writeTimeout)
		defer t.Stop()
		select {
		case c.outQ <- it:
			return len(p), nil
		case <-t.C:
			return 0, errOSSWriteTimeout
		case <-c.closed:
			return 0, errOSSClosed
		}
	}
}

// Close 复刻 0x1533c60：关闭并遍历会话表逐个 DeleteCache（对象删除）。
func (c *ossConn) Close() error {
	if c.isOff {
		return errors.New("already closed")
	}
	var first bool
	c.once.Do(func() {
		first = true
		c.isOff = true
		close(c.closed)
	})
	if !first {
		return errors.New("already closed")
	}
	c.sessMu.Lock()
	keys := make([]string, 0, len(c.sessions))
	for k := range c.sessions {
		keys = append(keys, k)
	}
	c.sessMu.Unlock()
	for _, k := range keys {
		c.cli.DeleteCache(k)
	}
	return nil
}

func (c *ossConn) DeleteCache(key string) { c.cli.DeleteCache(key) }

func (c *ossConn) LocalAddr() net.Addr                { return c.local }
func (c *ossConn) SetDeadline(t time.Time) error      { return nil }
func (c *ossConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *ossConn) SetWriteDeadline(t time.Time) error { return nil }

// addSession 注册客户端 key（握手成功后调用；对应 ReadHandshakeLoop 的 mapassign +0x40）。
func (c *ossConn) addSession(key string) {
	c.sessMu.Lock()
	s := c.sessions[key]
	if s == nil {
		s = &ossSession{addr: key}
		c.sessions[key] = s
	}
	c.sessMu.Unlock()
}

// ReadHandshakeLoop 复刻 0x1534060：轮询 logo 对象完成握手。
// 注意：原版 DeleteCache("logo") 只在进入循环前执行一次（0x15340c0，循环头是 0x1534122），
// 之后每 pollInterval 轮询一次 Read("logo")；若放进循环里会把客户端 PUT 的 logo w.jpg 和
// 服务端 PUT 的 logo r.jpg 每次都删掉，导致双方永远握不上手。
func (c *ossConn) ReadHandshakeLoop() {
	c.cli.DeleteCache(ossHandshakeKey)
	t := time.NewTicker(c.pollInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
		case <-c.closed:
			return
		}
		if c.isOff {
			return
		}
		body, err := c.cli.Read(ossHandshakeKey)
		if err != nil {
			continue
		}
		// 原版 A8mTY9Bz(0x6fc300) 校验：等价于 net.SplitHostPort 能否解析（必须含单个冒号分隔的 host:port）。
		if _, _, err := net.SplitHostPort(string(body)); err != nil {
			continue
		}
		key := string(body)
		c.addSession(key)
		ack := append(append([]byte(nil), body...), "|sso|ok"...)
		_ = c.cli.Write(ossAddr{key: ossHandshakeKey}, ack)
	}
}

// ReadLoop 复刻 0x15343c0：周期遍历会话表，轮询每个 key 的 w 对象，读到新包投递；失败计数，超限移除。
func (c *ossConn) ReadLoop() {
	t := time.NewTicker(c.pollInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
		case <-c.closed:
			return
		}
		if c.isOff {
			return
		}
		c.sessMu.Lock()
		keys := make([]string, 0, len(c.sessions))
		for k := range c.sessions {
			keys = append(keys, k)
		}
		c.sessMu.Unlock()
		for _, k := range keys {
			if c.isOff {
				return
			}
			data, err := c.cli.Read(k)
			if err != nil {
				c.sessMu.Lock()
				s := c.sessions[k]
				drop := false
				if s != nil {
					s.count++
					if c.tickLimit > 0 && s.count > c.tickLimit {
						delete(c.sessions, k)
						drop = true
					}
				}
				c.sessMu.Unlock()
				_ = drop
				continue
			}
			c.sessMu.Lock()
			if s := c.sessions[k]; s != nil {
				s.count = 0
			}
			c.sessMu.Unlock()
			if len(data) > 0 {
				pkt := ossPacket{data: data, addr: ossAddr{key: k}}
				select {
				case c.in <- pkt:
				case <-c.closed:
					return
				default:
					// 队列满则丢弃（与原版有界通道写入一致）
				}
			}
		}
	}
}

// ossTransport 对应原版 ZAPpbWbRt 建立的 OSS 隧道：虚拟 PacketConn + KCP 监听 + 两个轮询协程。
type ossTransport struct {
	conn *ossConn
	kl   *kcpListener
	done chan struct{}
	once sync.Once
}

func newOSSTransport(l *Listener) (*ossTransport, error) {
	block, err := newKCPBlockCrypt([]byte(md5HexString(l.EncryptSalt)))
	if err != nil {
		return nil, err
	}
	conn := newOSSConn(l)
	kl := newKCPListenerWithConn(conn, block, 0, 0)
	t := &ossTransport{conn: conn, kl: kl, done: make(chan struct{})}
	go func() { defer func() { _ = recover() }(); conn.ReadHandshakeLoop() }()
	go func() { defer func() { _ = recover() }(); conn.ReadLoop() }()
	return t, nil
}

func (t *ossTransport) Close() error {
	var first bool
	t.once.Do(func() {
		close(t.done)
		first = true
	})
	if !first {
		return nil
	}
	_ = t.conn.Close()
	if t.kl != nil {
		_ = t.kl.Close()
	}
	return nil
}

// ossAcceptLoop 对应原版 Kq_vIHBt_VBh(0x153b8c0)：AcceptKCP → BhVjJZnLeo(0x153a9e0) 设会话参数 →
// 新协程 handleListenerConn。
func (a *activeListener) ossAcceptLoop(l *Listener) {
	for {
		sess, err := a.kl.AcceptKCP()
		if err != nil {
			return
		}
		// 原版 0x153a9e0 Gtbv6RP9J.BhVjJZnLeo
		sess.SetStreamMode(true)
		sess.SetWindowSize(0x400, 0x400)
		sess.SetNoDelay(0, 10, 0, 1)
		sess.SetACKNoDelay(true)
		sess.SetWriteDelay(true)
		go handleListenerConn(sess, l)
	}
}

// 保留 httptrace 引用避免未来需要时被误删（fasthttp 连接等待语义近似）。
var _ = httptrace.ClientTrace{}
var _ = log.Printf
