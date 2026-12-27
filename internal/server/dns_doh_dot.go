package server

// DoH (RFC 8484, HTTPS application/dns-message) 与 DoT (RFC 7858, TLS + 2B 长度前缀) 服务端。
//
// 与原版 dnsTransport 复用同一套 KCP over DNS 解析与应答逻辑（handleQuerySend），
// 并在同一监听端口上同时保留 UDP DNS 服务（TCP 与 UDP 同端口号可并存）。

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"time"
)

// dohBufferedConn 将已被 Peek 预读过的 bufio.Reader 中的字节继续读给上层（避免丢预读字节）。
type dohBufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *dohBufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// chanListener 从 channel 接收连接供 http.Server.Serve 使用（关闭时从 ch 返回 nil）。
type chanListener struct {
	ch   <-chan net.Conn
	wrap func(net.Conn) net.Conn
	addr net.Addr
}

func (l *chanListener) Accept() (net.Conn, error) {
	c, ok := <-l.ch
	if !ok {
		return nil, io.EOF
	}
	if l.wrap != nil {
		c = l.wrap(c)
	}
	return c, nil
}

func (l *chanListener) Close() error { return nil }
func (l *chanListener) Addr() net.Addr {
	if l.addr != nil {
		return l.addr
	}
	return dummyTCPAddr{}
}

type dummyTCPAddr struct{}

func (dummyTCPAddr) Network() string { return "tcp" }
func (dummyTCPAddr) String() string  { return "0.0.0.0:0" }

func selfSignedTLSCfg(lnAddr string) (*tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	host, _, _ := net.SplitHostPort(lnAddr)
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	ip := net.ParseIP(host)
	if ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else if host != "" {
		tmpl.DNSNames = []string{host}
	}
	tmpl.DNSNames = append(tmpl.DNSNames, "localhost")
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

// emptyReplyFor 为未产生应答的查询构造合法空 TXT 应答（避免 DoH/DoT 客户端读空 body 解析报错）。
func emptyReplyFor(pkt []byte) []byte {
	if len(pkt) < 12 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	if qd != 1 {
		return buildDNSReply(pkt, nil, 0x8001, 0, nil, false, false)
	}
	labels, nx, ok := parseQueryName(pkt, 12)
	if !ok || nx+4 > len(pkt) {
		return nil
	}
	q := dnsQuestionRec{labels: labels, qtype: binary.BigEndian.Uint16(pkt[nx:]), qclass: binary.BigEndian.Uint16(pkt[nx+2:])}
	return buildDNSReply(pkt, []dnsQuestionRec{q}, 0x8400, 0, nil, false, false)
}

func (t *dnsTransport) processTCPQuery(pkt []byte) []byte {
	var out []byte
	t.handleQuerySend(pkt, func(b []byte) { out = b })
	if len(out) == 0 {
		out = emptyReplyFor(pkt)
	}
	return out
}

func (t *dnsTransport) startDoHDoT(l *Listener) error {
	tlsCfg, err := selfSignedTLSCfg(l.ListenAddr)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", l.ListenAddr)
	if err != nil {
		return err
	}
	tlsLn := tls.NewListener(ln, tlsCfg)
	t.extraLns = append(t.extraLns, tlsLn)

	if l.Mode == "doh" {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			body, err := io.ReadAll(io.LimitReader(r.Body, 65536))
			if err != nil || len(body) < 12 {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			resp := t.processTCPQuery(body)
			if len(resp) == 0 {
				http.Error(w, "bad dns query", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			w.Header().Set("Content-Length", strconv.Itoa(len(resp)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(resp)
		})
		// 同端口自动分流：首字节 0x16（TLS ClientHello）走 HTTPS，其余按明文 HTTP DoH 处理。
		// 这样客户端裸 IP:port（默认 http://）与显式 https:// URL 均可连入同一自研 DoH 监听。
		tlsCh := make(chan net.Conn, 64)
		plainCh := make(chan net.Conn, 64)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					close(tlsCh)
					close(plainCh)
					return
				}
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReaderSize(c, 8)
				b, err := br.Peek(1)
				_ = c.SetReadDeadline(time.Time{})
				if err != nil {
					_ = c.Close()
					continue
				}
				pc := &dohBufferedConn{Conn: c, r: br}
				if len(b) > 0 && b[0] == 0x16 {
					tlsCh <- pc
				} else {
					plainCh <- pc
				}
			}
		}()
		_ = tlsLn // 不再直接 Serve tlsLn（统一由下方分流包装 TLS），Close 时通过 extraLns 关闭底层 ln
		go func() {
			_ = (&http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: handler}).Serve(&chanListener{ch: tlsCh, wrap: func(c net.Conn) net.Conn { return tls.Server(c, tlsCfg) }})
		}()
		go func() {
			_ = (&http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: handler}).Serve(&chanListener{ch: plainCh})
		}()
		return nil
	}

	// dot: TLS over TCP，2 字节大端长度前缀 + DNS 报文（单连接支持多帧直到 EOF）
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				for {
					var hdr [2]byte
					if _, err := io.ReadFull(c, hdr[:]); err != nil {
						return
					}
					n := int(binary.BigEndian.Uint16(hdr[:]))
					if n < 12 || n > 65535 {
						return
					}
					buf := make([]byte, n)
					if _, err := io.ReadFull(c, buf); err != nil {
						return
					}
					resp := t.processTCPQuery(buf)
					if len(resp) == 0 {
						resp = emptyReplyFor(buf)
					}
					if len(resp) == 0 {
						return
					}
					out := make([]byte, 2+len(resp))
					binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
					copy(out[2:], resp)
					if _, err := c.Write(out); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return nil
}
