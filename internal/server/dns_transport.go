package server

// DNS 隧道服务端（原版 B7EtaOzW4AM.FWYv0HBmeQt / 0x14a8540，dns/doh/dot 三种监听共用；
// 启动入口 Gtbv6RP9J.UPdcf_fhhzKX / 0x153bc60；accept 循环 Gtbv6RP9J.LQTdRYdRBi / 0x153b5c0 + AiI5oNHbD28N / 0x14a8440）。
//
// 结构（与原版对应）：
//   - 一条 UDP 套接字（ListenAddr）收发 DNS 报文；内核不是真的 UDP，而是自造的 KCP 监听（0x1211ec0
//     ListenWithOptions：block=nil、dataShards=0、parityShards=0，即不使用 AES 与 FEC，KCP 报文明文）。
//   - KCP 的 net.PacketConn 是虚拟连接（原版 L4yy9Fzhnz.TleTSaVhZ）：ReadFrom 消费来自 DNS 查询记录
//     的 KCP 包，WriteTo 把 KCP 输出帧放进按客户端 ID（8 字节，NtNlQbPg）索引的发送队列（原版
//     L4yy9Fzhnz.XTb0MV9CFJe 池：SendQueue/Stash/Unstash/Lookup），由下一次 DNS 应答带回。
//   - 查询：QNAME = base32(小写无填充，按 ≤63 字节切 label) + DNSDomain；payload = [8B clientID] + 记录序列：
//     首字节 >=0xe0 为控制记录（0xe3 数据前导：跳过 n=首字节-0xe0 字节；0xe8 轮询：跳过 8 字节），
//     首字节 <0xe0 为数据记录（1B 长度 + 该长度的 KCP 包，明文）。
//     0x14a69a0 收包循环、0x14a5c60 解析、0x14a5a60 记录解析、0x14a7080 应答循环。
//   - 应答：同一 question 回显，flags 0x8400(QR|AA|RD)，Answer 一条 TXT(TTL 60)：
//     rdata = [1B charlen][(u16 BE len + KCP 帧)*]，无数据时 rdata = 0x00（rdlen=1）；请求带 OPT 时回显 OPT
//     （class 4096）；有数据则等到 KCP 输出为止，最多等 1s（0x14a7080 内 1s 定时器 + 池 Unstash/SendQueue）。
//   - 会话参数（0x14a8440 AiI5oNHbD28N，accept 后设置）：stream=1、WndSize(64,64)、NoDelay(0,10,0,1)、
//     ACKNoDelay=1、WriteDelay=1、MTU=maxRdata-2（maxRdata 由 0x14a7ca0 按 MaxDNSsize 计算，512→217→MTU 215）。
//   - 错误应答（0x14a5c60 实测）：base32 解码失败 / payload<8 / qtype!=TXT → NXDOMAIN 0x8403；
//     域名后缀不匹配 → 0x8003；opcode!=0 → 0x8404；qd!=1 → 0x8001；QR=1 的包忽略。
//
// 说明：KCP 会话本身走 kcp_session.go 的通用实现（net.PacketConn 抽象）与 handleListenerAgent 明文握手。

import (
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	dnsRecordControlMin = 0xe0
	dnsWaitTimeout      = time.Second // 0x14a7080: 1s 定时器 0x3b9aca00
	dnsPayloadMax       = 0x1000      // 0x14a69a0: 收包缓冲 4096
)

var errDNSClosed = errors.New("dns transport closed")

// dnsAddr 对应原版 L4yy9Fzhnz.NtNlQbPg（8 字节客户端 ID；String() 返回 16 位十六进制）。
type dnsAddr [8]byte

func (a dnsAddr) Network() string { return "udp" }
func (a dnsAddr) String() string  { return hex.EncodeToString(a[:]) }

// dnsInPacket 对应原版 L4yy9Fzhnz.iHPDSSG（{data []byte; addr net.Addr}）。
type dnsInPacket struct {
	data []byte
	addr dnsAddr
}

// dnsCIDState 对应池条目 gg8uflSePKue：按客户端 ID 的发送队列（SendQueue cap 128）+ 唤醒信号。
type dnsCIDState struct {
	mu   sync.Mutex
	out  [][]byte
	wake chan struct{}
}

// dnsPool 对应原版 L4yy9Fzhnz.XTb0MV9CFJe（XTb0MV9CFJe.Lookup/SendQueue/Stash/Unstash）。
type dnsPool struct {
	mu    sync.Mutex
	state map[string]*dnsCIDState
}

func newDNSPool() *dnsPool {
	return &dnsPool{state: make(map[string]*dnsCIDState)}
}

func (p *dnsPool) get(key string) *dnsCIDState {
	p.mu.Lock()
	st := p.state[key]
	if st == nil {
		st = &dnsCIDState{wake: make(chan struct{}, 1)}
		p.state[key] = st
	}
	p.mu.Unlock()
	return st
}

// enqueue 对应 WriteTo → SendQueue：把 KCP 输出帧追加到该客户端队列（原版队列容量 128，满了会阻塞；
// 这里同样用有界队列，消费者是下一次 DNS 应答/轮询）。
func (st *dnsCIDState) enqueue(b []byte) {
	cp := make([]byte, len(b))
	copy(cp, b)
	st.mu.Lock()
	if len(st.out) < 128 {
		st.out = append(st.out, cp)
	}
	st.mu.Unlock()
	select {
	case st.wake <- struct{}{}:
	default:
	}
}

// dnsConn 对应原版 L4yy9Fzhnz.TleTSaVhZ（虚拟 PacketConn，interface itab 0x1db36fc0）。
type dnsConn struct {
	local  net.Addr
	in     chan dnsInPacket
	closed chan struct{}
	once   sync.Once
	pool   *dnsPool
}

func newDNSConn(local net.Addr, pool *dnsPool) *dnsConn {
	return &dnsConn{
		local:  local,
		in:     make(chan dnsInPacket, 100), // 原版 chan 容量 0x64
		closed: make(chan struct{}),
		pool:   pool,
	}
}

// deliver 把一条数据记录（KCP 包）投给 KCP 监听的 ReadFrom。
func (c *dnsConn) deliver(data []byte, addr dnsAddr) bool {
	pkt := dnsInPacket{data: data, addr: addr}
	select {
	case c.in <- pkt:
		return true
	case <-c.closed:
		return false
	}
}

func (c *dnsConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-c.in:
		n := copy(p, pkt.data)
		return n, pkt.addr, nil
	case <-c.closed:
		return 0, nil, errDNSClosed
	}
}

func (c *dnsConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, errDNSClosed
	default:
	}
	var key string
	switch a := addr.(type) {
	case dnsAddr:
		key = a.String()
	case *dnsAddr:
		key = a.String()
	default:
		// 原版 NtNlQbPg 为值类型地址；非本类型（不应出现）按字符串兜底
		key = addr.String()
	}
	c.pool.get(key).enqueue(p)
	return len(p), nil
}

func (c *dnsConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *dnsConn) LocalAddr() net.Addr                { return c.local }
func (c *dnsConn) SetDeadline(t time.Time) error      { return nil }
func (c *dnsConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *dnsConn) SetWriteDeadline(t time.Time) error { return nil }

// dnsTransport 对应原版 B7EtaOzW4AM.FWYv0HBmeQt 的 DNS 服务（UDP 收发 + 解析 + 应答）。
type dnsTransport struct {
	udp       net.PacketConn
	conn      *dnsConn
	kl        *kcpListener
	domain    string   // Listener.DNSDomain（小写化后的标签列表）
	domainLbl []string // 拆成 label，便于逐 label 比对后缀（大小写不敏感）
	maxDNS    int      // 全局 MaxDNSsize（原版 0x1e203528）
	maxRdata  int      // 0x14a7ca0 返回值（512 → 217）
	mtu       int      // maxRdata-2（<82 时回退 0x3a4）

	extraLns []net.Listener // doh/dot 额外的 TCP TLS 监听（Close 时一并释放）

	done chan struct{}
	once sync.Once
}

// dnsMaxRdata 复刻 0x14a7ca0：用 4 个固定总长 254 的随机 question 模板 + OPT(class=uint16(MaxDNSsize))
// 二分求「报文长度不超过 MaxDNSsize 的最大 TXT rdata 长度」。实测 MaxDNSsize=512 → 217（常量偏移 295）。
// 原版要求返回值 ≥ 82（rax-2 ≥ 0x50），否则 FWYv0HBmeQt 报错返回。
func dnsMaxRdata(maxDNS int) int {
	r := maxDNS - 295
	if r < 82 {
		return 0
	}
	return r
}

// newDNSTransport 对应 FWYv0HBmeQt 成功路径：建 UDP 套接字 → 虚拟 PacketConn → KCP 监听 → 起收包/应答循环。
func newDNSTransport(l *Listener) (*dnsTransport, error) {
	maxDNS := l.MaxDNSsize
	if maxDNS <= 0 {
		maxDNS = 0x200
	}
	maxRdata := dnsMaxRdata(maxDNS)
	if maxRdata == 0 {
		return nil, errors.New("invalid max dns size")
	}
	mtu := maxRdata - 2
	if mtu < 0x50 {
		mtu = 0x3a4
	}
	udp, err := net.ListenPacket("udp", l.ListenAddr)
	if err != nil {
		return nil, err
	}
	t := &dnsTransport{
		udp:      udp,
		domain:   strings.ToLower(strings.TrimSuffix(l.DNSDomain, ".")),
		maxDNS:   maxDNS,
		maxRdata: maxRdata,
		mtu:      mtu,
		done:     make(chan struct{}),
	}
	if t.domain != "" {
		t.domainLbl = strings.Split(t.domain, ".")
	}
	pool := newDNSPool()
	t.conn = newDNSConn(udp.LocalAddr(), pool)
	// 原版 0x1211ec0：block=nil（不加密）、dataShards=0/parityShards=0（无 FEC）
	t.kl = newKCPListenerWithConn(t.conn, nil, 0, 0)
	go t.rxLoop(l)
	if l.Mode == "doh" || l.Mode == "dot" {
		if err := t.startDoHDoT(l); err != nil {
			_ = t.Close()
			return nil, err
		}
	}
	return t, nil
}

func (t *dnsTransport) Close() error {
	var first bool
	t.once.Do(func() {
		close(t.done)
		first = true
	})
	if !first {
		return nil
	}
	_ = t.conn.Close()
	_ = t.udp.Close()
	for _, ln := range t.extraLns {
		_ = ln.Close()
	}
	if t.kl != nil {
		_ = t.kl.Close()
	}
	return nil
}

// rxLoop 对应 0x14a69a0：循环 ReadFrom UDP → 解 DNS → 解析 → 投递数据记录 / 应答。
func (t *dnsTransport) rxLoop(l *Listener) {
	buf := make([]byte, dnsPayloadMax)
	for {
		n, from, err := t.udp.ReadFrom(buf)
		if err != nil {
			select {
			case <-t.done:
				return
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			log.Printf("[E]  recvLoop: %v", err)
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go t.handleQuery(pkt, from)
	}
}

// parseQueryName 读取 offset 处的 QNAME 标签（不支持压缩指针，问题区不会压缩）。
func parseQueryName(pkt []byte, off int) (labels [][]byte, next int, ok bool) {
	for {
		if off >= len(pkt) {
			return nil, 0, false
		}
		l := int(pkt[off])
		off++
		if l == 0 {
			return labels, off, true
		}
		if l&0xc0 != 0 {
			return nil, 0, false
		}
		if off+l > len(pkt) {
			return nil, 0, false
		}
		labels = append(labels, pkt[off:off+l])
		off += l
	}
}

func (t *dnsTransport) suffixMatch(labels [][]byte) bool {
	if len(t.domainLbl) == 0 {
		return true
	}
	if len(labels) < len(t.domainLbl) {
		return false
	}
	off := len(labels) - len(t.domainLbl)
	for i, dl := range t.domainLbl {
		if strings.ToLower(string(labels[off+i])) != dl {
			return false
		}
	}
	return true
}

// dnsQuestionRec 对应 miekg/dns 的 Question（Name 按标签保存）。
type dnsQuestionRec struct {
	labels [][]byte
	qtype  uint16
	qclass uint16
}

// packDNSName 按 miekg/dns 的压缩规则写域名：对每个后缀（小写键）记录偏移，命中则写 0xC000|off。
// 原版应答是 miekg/dns 重新打包的，所以 qd>1 时第二个及以后的问题名、以及后缀相同但前缀不同的
// 名字都会用压缩指针回显（130 字节级实测：第二个同名问题写成 c00c；不同前缀同名后缀写成 c0xx）。
func packDNSName(buf []byte, labels [][]byte, comp map[string]int) []byte {
	for i := 0; i < len(labels); i++ {
		if len(labels[i]) == 0 {
			continue
		}
		key := lowerJoin(labels[i:])
		if off, ok := comp[key]; ok && off < 0x4000 {
			return append(buf, byte(0xc0|off>>8), byte(off))
		}
		if len(buf) < 0x4000 {
			comp[key] = len(buf)
		}
		buf = append(buf, byte(len(labels[i])))
		buf = append(buf, labels[i]...)
	}
	return append(buf, 0)
}

func lowerJoin(labels [][]byte) string {
	var sb strings.Builder
	for i, l := range labels {
		if i > 0 {
			sb.WriteByte('.')
		}
		sb.WriteString(strings.ToLower(string(l)))
	}
	return sb.String()
}

// buildDNSReply 构造应答：question 区按 miekg/dns 风格压缩重打包（q 为解析出的 question 列表）、
// 可选 TXT answer（name 指针 → 第一个 question 名）与 OPT（原请求带 Additional 时，class 恒 4096、ttl 0）。
func buildDNSReply(req []byte, qs []dnsQuestionRec, flags uint16, an int, txtRdata []byte, withTXT, withOPT bool) []byte {
	out := make([]byte, 12, 64+len(txtRdata))
	binary.BigEndian.PutUint16(out[0:], binary.BigEndian.Uint16(req[0:]))
	binary.BigEndian.PutUint16(out[2:], flags)
	binary.BigEndian.PutUint16(out[4:], uint16(len(qs)))
	binary.BigEndian.PutUint16(out[6:], uint16(an))
	if withOPT {
		binary.BigEndian.PutUint16(out[10:], 1)
	}
	comp := make(map[string]int)
	for _, q := range qs {
		out = packDNSName(out, q.labels, comp)
		out = append(out, byte(q.qtype>>8), byte(q.qtype), byte(q.qclass>>8), byte(q.qclass))
	}
	if withTXT {
		out = append(out, 0xc0, 0x0c)  // name pointer → 第一个 question 名（offset 12）
		out = append(out, 0x00, 0x10)  // TXT
		out = append(out, 0x00, 0x01)  // IN
		out = append(out, 0, 0, 0, 60) // TTL 60
		out = append(out, byte(len(txtRdata)>>8), byte(len(txtRdata)))
		out = append(out, txtRdata...)
	}
	if withOPT {
		// OPT：name=root, type=41, class=4096(UDP size), ttl=0, rdlen=0
		out = append(out, 0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	}
	return out
}

// encodeTXTRdata 把 KCP 帧序列编码为 TXT rdata：[1B charlen][(u16 BE len + 帧)*]；空 = [0x00]。
func encodeTXTRdata(frames [][]byte) []byte {
	if len(frames) == 0 {
		return []byte{0x00}
	}
	contentLen := 0
	for _, f := range frames {
		contentLen += 2 + len(f)
	}
	content := make([]byte, 0, contentLen)
	var l [2]byte
	for _, f := range frames {
		binary.BigEndian.PutUint16(l[:], uint16(len(f)))
		content = append(content, l[0], l[1])
		content = append(content, f...)
	}
	// char-string 每段最多 255 字节
	var rdata []byte
	for len(content) > 0 {
		chunk := len(content)
		if chunk > 255 {
			chunk = 255
		}
		rdata = append(rdata, byte(chunk))
		rdata = append(rdata, content[:chunk]...)
		content = content[chunk:]
	}
	return rdata
}

// handleQuery 单条 DNS 查询的解析与应答（原版 0x14a5c60 解析 + 0x14a7080 应答合并到每次查询的处理里；
// 并发查询各自独立等待，与原版「两个协程 + 通道」的并发语义一致）。
func (t *dnsTransport) handleQuery(pkt []byte, from net.Addr) {
	t.handleQuerySend(pkt, func(resp []byte) { _, _ = t.udp.WriteTo(resp, from) })
}

// handleQuerySend 处理单条 DNS 查询并通过 send 回调返回应答（UDP / DoH / DoT 共用解析与 KCP 投递逻辑）。
func (t *dnsTransport) handleQuerySend(pkt []byte, send func([]byte)) {
	if len(pkt) < 12 {
		return
	}
	reqFlags := binary.BigEndian.Uint16(pkt[2:4])
	if reqFlags&0x8000 != 0 {
		return // QR=1：响应包，忽略
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	ar := int(binary.BigEndian.Uint16(pkt[10:12]))
	withOPT := ar > 0

	// 解析 question 区（qd 个）：按 miekg/dns 的 ReadName 语义，标签只认长度字节 1..63（>=0xe0 或高位
	// 置位的压缩指针另论，此处问题区按普通标签解），总长 >255 报 "name is longer than 255 octets" 且不应答。
	off := 12
	var qs []dnsQuestionRec
	qend := 12
	for i := 0; i < qd; i++ {
		var labels [][]byte
		nx, ok := 0, false
		labels, nx, ok = parseQueryName(pkt, off)
		if !ok || nx+4 > len(pkt) {
			return
		}
		nameLen := 1
		for _, lb := range labels {
			nameLen += 1 + len(lb)
		}
		if nameLen > 255 {
			return
		}
		off = nx
		qs = append(qs, dnsQuestionRec{
			labels: labels,
			qtype:  binary.BigEndian.Uint16(pkt[off:]),
			qclass: binary.BigEndian.Uint16(pkt[off+2:]),
		})
		off += 4
		qend = off
	}
	if qd == 0 {
		// 原版：qd=0 → flags 0x8001、qdcount 0、仅回 OPT（130 字节级实测）
		resp := make([]byte, 12)
		copy(resp[0:2], pkt[0:2])
		binary.BigEndian.PutUint16(resp[2:], 0x8001)
		if withOPT {
			binary.BigEndian.PutUint16(resp[10:], 1)
			resp = append(resp, 0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
		}
		send(resp)
		return
	}
	qLabels := qs[0].labels
	qtype := qs[0].qtype

	reply := func(flags uint16, withTXT bool, rdata []byte, an int) {
		resp := buildDNSReply(pkt, qs, flags, an, rdata, withTXT, withOPT)
		send(resp)
	}

	opcode := int(reqFlags>>11) & 0xf
	switch {
	case opcode != 0:
		reply(0x8404, false, nil, 0)
		return
	case qd != 1:
		// 原版实测：qd!=1 → flags 0x8001，question 区按 miekg/dns 压缩重打包回显（AN=0、NS=0、保留 OPT）
		reply(0x8001, false, nil, 0)
		return
	case qtype != 16:
		// 原版 0x14a5c60: qtype!=TXT → NXDOMAIN 0x8403
		reply(0x8403, false, nil, 0)
		return
	}

	if !t.suffixMatch(qLabels) {
		// 原版 0x14a5c60 后缀 TrimSuffix 失败：flags 0x8003
		reply(0x8003, false, nil, 0)
		return
	}
	suffixN := len(t.domainLbl)
	sub := qLabels[:len(qLabels)-suffixN]
	if len(sub) == 0 {
		// 没有 payload 标签（纯域名查询）
		reply(0x8403, false, nil, 0)
		return
	}
	var sb strings.Builder
	for _, l := range sub {
		sb.Write(l)
	}
	b32 := strings.ToUpper(sb.String())
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(b32)
	if err != nil {
		// 原版日志：NXDOMAIN: base32 decoding: illegal base32 data at input byte N（错误应答 0x8403）
		reply(0x8403, false, nil, 0)
		return
	}
	if len(raw) < 8 {
		// 原版 0x14a69a0: len<8 且非 flags 位 → 报错日志 + 0x8403
		reply(0x8403, false, nil, 0)
		return
	}
	if len(raw) > t.maxDNS {
		reply(0x8403, false, nil, 0)
		return
	}
	var cid dnsAddr
	copy(cid[:], raw[:8])
	rest := raw[8:]

	// 解析记录序列（0x14a5a60）：ctl>=0xe0 跳过 n=ctl-0xe0 字节；data：1B 长度 + KCP 包
	var frames [][]byte
	j := 0
	for j < len(rest) {
		b := int(rest[j])
		j++
		if b >= dnsRecordControlMin {
			n := b - dnsRecordControlMin
			if j+n > len(rest) {
				break
			}
			j += n
			continue
		}
		n := b
		if j+n > len(rest) {
			break
		}
		if n > 0 {
			rec := make([]byte, n)
			copy(rec, rest[j:j+n])
			frames = append(frames, rec)
		}
		j += n
	}

	for _, f := range frames {
		if !t.conn.deliver(f, cid) {
			return
		}
	}

	// 等 KCP 输出（最多 1s）：优先取已排队帧；没有则等唤醒或超时
	st := t.conn.pool.get(cid.String())
	framesOut := t.collectFrames(st, len(pkt[12:qend]), withOPT)

	rdata := encodeTXTRdata(framesOut)
	reply(0x8400, true, rdata, 1)
}

// frameBudget 计算给定 question 长度 + OPT 情况下，应答 TXT rdata 可容纳的 content 字节上限。
func (t *dnsTransport) frameBudget(qlen int, withOPT bool) int {
	// wire = 12 + qlen + (2+10+rdataLen) + (11 if opt) <= maxDNS
	overhead := 12 + qlen + 12
	if withOPT {
		overhead += 11
	}
	avail := t.maxDNS - overhead
	if avail < 1 {
		return 0
	}
	// rdata = charlen(1) + content（content <=255 时单段；超出时分段，额外每段 +1）
	if avail-1 > 255 {
		// 仅当 MaxDNSsize 很大时才可能；按分段规则保守计算
		best := 0
		for c := 1; c <= avail-1; c++ {
			segs := (c + 254) / 255
			if 1+c+segs-1 <= avail {
				best = c
			} else {
				break
			}
		}
		return min(best, t.maxRdata)
	}
	c := avail - 1
	if c > t.maxRdata {
		c = t.maxRdata
	}
	if c < 0 {
		c = 0
	}
	return c
}

// collectFrames 取出发送队列中能塞进本次应答的帧（贪心）；没有则等最多 1s 看 KCP 是否产生输出。
func (t *dnsTransport) collectFrames(st *dnsCIDState, qlen int, withOPT bool) [][]byte {
	budget := t.frameBudget(qlen, withOPT)
	take := func() [][]byte {
		if budget <= 0 {
			return nil
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		var got [][]byte
		used := 0
		for i := 0; i < len(st.out); i++ {
			f := st.out[i]
			if used+2+len(f) > budget {
				break
			}
			used += 2 + len(f)
			got = append(got, f)
		}
		if len(got) > 0 {
			st.out = append([][]byte(nil), st.out[len(got):]...)
		}
		return got
	}
	if got := take(); len(got) > 0 {
		return got
	}
	timer := time.NewTimer(dnsWaitTimeout)
	defer timer.Stop()
	for {
		select {
		case <-st.wake:
			if got := take(); len(got) > 0 {
				return got
			}
		case <-timer.C:
			return nil
		case <-t.done:
			return nil
		}
	}
}

// dnsAcceptLoop 对应原版 LQTdRYdRBi(0x153b5c0)：AcceptKCP → AiI5oNHbD28N 设会话参数 → 新协程 handleListenerConn。
func (a *activeListener) dnsAcceptLoop(l *Listener) {
	mtu := a.dns.mtu
	for {
		sess, err := a.kl.AcceptKCP()
		if err != nil {
			return
		}
		// 原版 0x14a8440 B7EtaOzW4AM.AiI5oNHbD28N
		sess.SetStreamMode(true)
		sess.SetWindowSize(0x40, 0x40)
		sess.SetNoDelay(0, 10, 0, 1)
		sess.SetACKNoDelay(true)
		sess.SetWriteDelay(true)
		sess.SetMtu(mtu)
		go handleListenerConn(sess, l)
	}
}
