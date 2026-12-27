package server

import (
	"bufio"
	cryptorand "crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 最小 RFC6455 服务端实现（替代原版 gorilla/websocket，保持行为一致）：
//   - Upgrade：校验 Connection/Upgrade/Sec-WebSocket-Key/Sec-WebSocket-Version，
//     Hijack 后写 101 + Sec-WebSocket-Accept。
//   - 帧：客户端帧必须带 mask；支持 126/127 扩展长度、分片（continuation）、
//     ping/pong（自动回 pong）、close。
//   - 发送：服务端帧不掩码；按 opcode 写单帧。
//
// 原版握手失败时由 gorilla Upgrader 先写 400 "Bad Request\n"（附 Sec-Websocket-Version: 13），
// 随后 handler 再把 "websocket handshake error: <err>" 写进响应体（130 实测）。

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

const (
	wsOpCont   = 0x0
	wsOpText   = 0x1
	wsOpBinary = 0x2
	wsOpClose  = 0x8
	wsOpPing   = 0x9
	wsOpPong   = 0xA
)

type wsConn struct {
	conn net.Conn
	br   *bufio.Reader
	wmu  sync.Mutex
}

func wsAcceptKey(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// wsUpgrade 完成 WebSocket 升级。失败时按 gorilla 风格写 400 与错误文案，返回 error。
func wsUpgrade(w http.ResponseWriter, r *http.Request) (*wsConn, error) {
	if !headerHasToken(r.Header.Get("Connection"), "upgrade") {
		wsHandshakeError(w, "websocket: the client is not using the websocket protocol: 'upgrade' token not found in 'Connection' header")
		return nil, errors.New("websocket handshake error")
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		wsHandshakeError(w, "websocket: the client is not using the websocket protocol: 'upgrade' token not found in 'Upgrade' header")
		return nil, errors.New("websocket handshake error")
	}
	if r.Method != http.MethodGet {
		wsHandshakeError(w, "websocket: the client is not using the websocket protocol: request method is not GET")
		return nil, errors.New("websocket handshake error")
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		wsHandshakeError(w, "websocket: not a websocket handshake: 'Sec-WebSocket-Key' header is missing or blank")
		return nil, errors.New("websocket handshake error")
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		wsHandshakeError(w, "websocket: unsupported version: 13 not found in 'Sec-Websocket-Version' header")
		return nil, errors.New("websocket handshake error")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		wsHandshakeError(w, "websocket: response does not implement http.Hijacker")
		return nil, errors.New("websocket handshake error")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAcceptKey(key) + "\r\n\r\n"
	if _, err := conn.Write([]byte(resp)); err != nil {
		conn.Close()
		return nil, err
	}
	br := rw.Reader
	if br == nil {
		br = bufio.NewReader(conn)
	}
	return &wsConn{conn: conn, br: br}, nil
}

func headerHasToken(v, token string) bool {
	for _, p := range strings.Split(v, ",") {
		if strings.EqualFold(strings.TrimSpace(p), token) {
			return true
		}
	}
	return false
}

func wsHandshakeError(w http.ResponseWriter, msg string) {
	h := w.Header()
	h.Set("Sec-Websocket-Version", "13")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = io.WriteString(w, "Bad Request\n")
	_, _ = io.WriteString(w, "websocket handshake error: "+msg)
}

func (c *wsConn) Close() error { return c.conn.Close() }

func (c *wsConn) writeFrame(opcode byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var hdr [10]byte
	hdr[0] = 0x80 | opcode
	n := len(payload)
	hn := 2
	switch {
	case n < 126:
		hdr[1] = byte(n)
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hn = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hn = 10
	}
	if _, err := c.conn.Write(hdr[:hn]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := c.conn.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

// WriteMessage 写单条 WebSocket 消息（text/binary）；与 gorilla 一样大帧可能被 TCP 分段，不影响语义。
func (c *wsConn) WriteMessage(opcode byte, data []byte) error {
	return c.writeFrame(opcode, data)
}

// WriteClose 发送正常关闭帧（RFC6455 1000），让浏览器 onclose 得到正常关闭码而不是 1006 异常断开。
func (c *wsConn) WriteClose() error {
	return c.writeFrame(wsOpClose, []byte{0x03, 0xE8})
}

// ReadMessage 读取下一条完整消息；自动回 pong；close 帧作为 opClose 消息返回（随后调用方应停止）。
func (c *wsConn) ReadMessage() (byte, []byte, error) {
	var msgOp byte
	var msg []byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(c.br, h[:]); err != nil {
			return 0, nil, err
		}
		fin := h[0]&0x80 != 0
		op := h[0] & 0x0F
		masked := h[1]&0x80 != 0
		ln := uint64(h[1] & 0x7F)
		switch ln {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(c.br, b[:]); err != nil {
				return 0, nil, err
			}
			ln = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(c.br, b[:]); err != nil {
				return 0, nil, err
			}
			ln = binary.BigEndian.Uint64(b[:])
		}
		if ln > 64<<20 {
			return 0, nil, fmt.Errorf("websocket read: frame too large (%d)", ln)
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, mask[:]); err != nil {
				return 0, nil, err
			}
		}
		payload := make([]byte, ln)
		if ln > 0 {
			if _, err := io.ReadFull(c.br, payload); err != nil {
				return 0, nil, err
			}
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
		switch op {
		case wsOpPing:
			_ = c.writeFrame(wsOpPong, payload)
			continue
		case wsOpPong:
			continue
		case wsOpClose:
			_ = c.writeFrame(wsOpClose, payload)
			return wsOpClose, payload, nil
		case wsOpCont:
			if msgOp == 0 {
				return 0, nil, errors.New("websocket: unexpected continuation frame")
			}
			msg = append(msg, payload...)
		default:
			if msgOp != 0 {
				return 0, nil, errors.New("websocket: unexpected new data frame before continuation completed")
			}
			msgOp = op
			msg = append(msg[:0], payload...)
		}
		if fin {
			return msgOp, msg, nil
		}
	}
}

// ---------------- WebSocket 客户端（Client.Add tp=ws：监听模式 agent 的 ws 服务端） ----------------

type wsClientConn struct {
	conn net.Conn
	br   *bufio.Reader
	wmu  sync.Mutex
	rbuf []byte
}

// wsDial 以客户端（gobwas/ws 风格）连接 ws:// 或 wss:// URL 并完成 101 握手。
//
// 130 原版实测：
//   - URL 走 url.ParseRequestURI（"not a url" → invalid URI for request；"127.0.0.1:1" → 同样报错）；
//   - 请求头顺序：Host / Upgrade: websocket / Connection: Upgrade / Sec-WebSocket-Version: 13 /
//     Sec-WebSocket-Key / (空行)；
//   - ws 默认端口 80、wss 443；wss 走 TLS（原版实测不校验证书：InsecureSkipVerify=true）；
//   - 代理：proxy=="" 直连；否则 url.Parse(proxy)（坏 URL 原样报错），scheme=="socks5" 走 SOCKS5（同 tcp），
//     其它任何 scheme（含 http/https/socks5h）都走 HTTP CONNECT（与原版一致，均出现 CONNECT 请求）；
//   - 非 101 → "unexpected HTTP response status: <code>"；
//   - Sec-WebSocket-Accept 不匹配 → `handshake error: bad "Sec-WebSocket-Accept" header`；
//   - 101 后直接走裸 TCP 密流（不做 WebSocket 帧封装；130 实测首字节即 encstream 帧长 0x3c）。
func wsDial(rawURL, proxy string, timeout time.Duration) (net.Conn, error) {
	// 原版先 url.Parse（host:port 无 scheme 时在这里报 "first path segment…"），再走 gobwas/ws
	// 的 url.ParseRequestURI（"not a url" 在这里报 "invalid URI for request"）。
	if _, perr := url.Parse(rawURL); perr != nil {
		return nil, unwrapURLParseErr(perr)
	}
	u, err := url.ParseRequestURI(rawURL)
	if err != nil {
		return nil, unwrapURLParseErr(err)
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return nil, fmt.Errorf("unexpected websocket scheme: %q", u.Scheme)
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "wss" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	var conn net.Conn
	if proxy == "" {
		conn, err = net.DialTimeout("tcp", host, timeout)
	} else {
		pu, perr := url.Parse(proxy)
		if perr != nil {
			return nil, unwrapURLParseErr(perr)
		}
		if pu.Scheme == "socks5" {
			conn, err = dialSocks5(pu, host, timeout)
		} else {
			conn, err = dialHTTPConnect(pu, host, timeout)
		}
	}
	if err != nil {
		return nil, err
	}
	if u.Scheme == "wss" {
		hostname := u.Hostname()
		// 原版 wss 不校验证书（130 实测：自签证书下 oracle 正常发出 GET Upgrade）
		cfg := &tls.Config{ServerName: hostname, InsecureSkipVerify: true}
		tc := tls.Client(conn, cfg)
		_ = tc.SetDeadline(time.Now().Add(timeout))
		if terr := tc.Handshake(); terr != nil {
			_ = conn.Close()
			return nil, terr
		}
		conn = tc
	}
	keyBytes := make([]byte, 16)
	_, _ = randRead(keyBytes)
	key := base64.StdEncoding.EncodeToString(keyBytes)
	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}
	req := "GET " + reqURI + " HTTP/1.1\r\nHost: " + u.Host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + key + "\r\n\r\n"
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(req)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	fields := strings.Fields(strings.TrimRight(statusLine, "\r\n"))
	if len(fields) < 2 {
		_ = conn.Close()
		return nil, errors.New("malformed HTTP response")
	}
	code, terr := strconv.Atoi(fields[1])
	if terr != nil {
		_ = conn.Close()
		return nil, errors.New("malformed HTTP response")
	}
	header := map[string]string{}
	for {
		line, lerr := br.ReadString('\n')
		if lerr != nil {
			_ = conn.Close()
			return nil, lerr
		}
		if line == "\r\n" || line == "\n" {
			break
		}
		if i := strings.Index(line, ":"); i > 0 {
			header[strings.ToLower(strings.TrimSpace(line[:i]))] = strings.TrimSpace(line[i+1:])
		}
	}
	if code != 101 {
		_ = conn.Close()
		return nil, fmt.Errorf("unexpected HTTP response status: %d", code)
	}
	if got := header["sec-websocket-accept"]; got != wsAcceptKey(key) {
		_ = conn.Close()
		return nil, errors.New(`handshake error: bad "Sec-WebSocket-Accept" header`)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// unwrapURLParseErr 保留 net/url 的 *url.Error 原文（原版控制端直接返回该错误字符串）。
func unwrapURLParseErr(err error) error { return err }

func randRead(b []byte) (int, error) {
	_, err := cryptorand.Read(b)
	return len(b), err
}

func (c *wsClientConn) writeFrame(opcode byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var hdr [14]byte
	hdr[0] = 0x80 | opcode
	n := len(payload)
	hn := 2
	switch {
	case n < 126:
		hdr[1] = 0x80 | byte(n)
	case n <= 65535:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hn = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hn = 10
	}
	var mask [4]byte
	_, _ = cryptorand.Read(mask[:])
	copy(hdr[hn:hn+4], mask[:])
	hn += 4
	if _, err := c.conn.Write(hdr[:hn]); err != nil {
		return err
	}
	if n > 0 {
		masked := make([]byte, n)
		for i := 0; i < n; i++ {
			masked[i] = payload[i] ^ mask[i%4]
		}
		if _, err := c.conn.Write(masked); err != nil {
			return err
		}
	}
	return nil
}

func (c *wsClientConn) Read(p []byte) (int, error) {
	for len(c.rbuf) == 0 {
		var h [2]byte
		if _, err := io.ReadFull(c.br, h[:]); err != nil {
			return 0, err
		}
		fin := h[0]&0x80 != 0
		op := h[0] & 0x0F
		masked := h[1]&0x80 != 0
		ln := uint64(h[1] & 0x7F)
		switch ln {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(c.br, b[:]); err != nil {
				return 0, err
			}
			ln = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(c.br, b[:]); err != nil {
				return 0, err
			}
			ln = binary.BigEndian.Uint64(b[:])
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, mask[:]); err != nil {
				return 0, err
			}
		}
		if ln > 64<<20 {
			return 0, errors.New("websocket: frame too large")
		}
		payload := make([]byte, ln)
		if ln > 0 {
			if _, err := io.ReadFull(c.br, payload); err != nil {
				return 0, err
			}
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
		switch op {
		case wsOpPing:
			_ = c.writeFrame(wsOpPong, payload)
			continue
		case wsOpPong:
			continue
		case wsOpClose:
			_ = c.writeFrame(wsOpClose, payload)
			_ = c.conn.Close()
			return 0, io.EOF
		case wsOpCont:
			c.rbuf = append(c.rbuf, payload...)
			if !fin {
				continue
			}
		case wsOpText, wsOpBinary:
			c.rbuf = append(c.rbuf, payload...)
			if !fin {
				// 继续读取后续分片（简化处理：循环外继续追加）
				// 为保持简单，将后续帧当作同一消息的延续
				for {
					var h2 [2]byte
					if _, err := io.ReadFull(c.br, h2[:]); err != nil {
						return 0, err
					}
					f2 := h2[0]&0x80 != 0
					o2 := h2[0] & 0x0F
					m2 := h2[1]&0x80 != 0
					l2 := uint64(h2[1] & 0x7F)
					switch l2 {
					case 126:
						var b [2]byte
						io.ReadFull(c.br, b[:])
						l2 = uint64(binary.BigEndian.Uint16(b[:]))
					case 127:
						var b [8]byte
						io.ReadFull(c.br, b[:])
						l2 = binary.BigEndian.Uint64(b[:])
					}
					var mk [4]byte
					if m2 {
						io.ReadFull(c.br, mk[:])
					}
					pl := make([]byte, l2)
					if l2 > 0 {
						io.ReadFull(c.br, pl)
					}
					if m2 {
						for i := range pl {
							pl[i] ^= mk[i%4]
						}
					}
					if o2 == wsOpPing {
						_ = c.writeFrame(wsOpPong, pl)
						continue
					}
					if o2 == wsOpClose {
						_ = c.conn.Close()
						return 0, io.EOF
					}
					c.rbuf = append(c.rbuf, pl...)
					if f2 {
						break
					}
				}
			}
		default:
			continue
		}
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

func (c *wsClientConn) Write(p []byte) (int, error) {
	if err := c.writeFrame(wsOpBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsClientConn) Close() error                       { return c.conn.Close() }
func (c *wsClientConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *wsClientConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *wsClientConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *wsClientConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *wsClientConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
