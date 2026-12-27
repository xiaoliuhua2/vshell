package server

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

// mrQbkP 多路复用会话（服务端角色），对应原版 mrQbkP.BMnsGf5xm4 / KvWAQNB / fKOpEBEWZL。
//
// 帧格式（Kuna ssi196EaC.Pack/UnPack + ii9sZtQ68.Pack + 130 原版 agent 实测）：
//   - 全部帧: [type u8][streamID u32 LE]...
//   - type 0 (PING)  / type 8 (PONG):  7B 头 [type][sid][len u16 LE] + payload（RFC3339Nano 时间串）
//   - type 3 (DATA + 消息末块) / type 4 (DATA 非末块): 7B 头 + payload（流数据块，≤0xff5=4085）
//   - type 1 (流 OPEN 的 ACK) / type 2 / type 6 (OPEN 流) / type 7 (FIN): 5B [type][sid]
//   - type 5 (窗口/消费确认): 13B [type][sid][u64 LE = (191484<<32)|已消费字节增量]
//     （191484=0x2ebfc，130 实测高 32 位恒定；低 32 位为增量）
//
// 流数据是字节流；上层 RPC 报文 = [u32 LE 长度][正文]。写入一条报文时拆成 ≤4085 字节块：
// 最后一块 type 3，之前 type 4。会话建立后双方立即各发一次 PING，之后服务端每 10s 一次
// （agent 每 5s），收到 type 0 一律以 type 8 回同 payload。
const (
	muxFrameChunk    = 0xff5
	muxCtrlStream    = 0xffffffff
	muxWindowHigh    = 0x2ebfc
	muxPingPeriod    = 10 * time.Second
	muxOpenAckWait   = 10 * time.Second
	muxReadMsgMaxLen = 64 << 20
)

var (
	errMuxClosed = errors.New("the mux has closed")
	errMuxConn   = errors.New("connection error")
)

type muxSession struct {
	conn     net.Conn
	r        *bufio.Reader
	clientID int

	wmu sync.Mutex

	mu      sync.Mutex
	streams map[uint32]*muxStream
	nextID  uint32
	closed  bool
	done    chan struct{}
}

type muxStream struct {
	s      *muxSession
	id     uint32
	mu     sync.Mutex
	cond   *sync.Cond
	chunks [][]byte
	eof    bool
	closed bool
	ackCh  chan struct{}
	ackOne sync.Once
}

func newMuxSession(conn net.Conn, br *bufio.Reader, clientID int) *muxSession {
	if br == nil {
		br = bufio.NewReaderSize(conn, 0x8000)
	}
	s := &muxSession{
		conn:     conn,
		r:        br,
		clientID: clientID,
		streams:  map[uint32]*muxStream{},
		nextID:   1,
		done:     make(chan struct{}),
	}
	go s.readLoop()
	go s.pingLoop()
	return s
}

func (s *muxSession) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *muxSession) writeRaw(b []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_, err := s.conn.Write(b)
	return err
}

func (s *muxSession) sendSmall(typ byte, sid uint32) error {
	var b [5]byte
	b[0] = typ
	binary.LittleEndian.PutUint32(b[1:], sid)
	return s.writeRaw(b[:])
}

func (s *muxSession) sendData(typ byte, sid uint32, payload []byte) error {
	buf := make([]byte, 7+len(payload))
	buf[0] = typ
	binary.LittleEndian.PutUint32(buf[1:5], sid)
	binary.LittleEndian.PutUint16(buf[5:7], uint16(len(payload)))
	copy(buf[7:], payload)
	return s.writeRaw(buf)
}

func (s *muxSession) sendWindow(sid uint32, delta uint32) error {
	var b [13]byte
	b[0] = 5
	binary.LittleEndian.PutUint32(b[1:5], sid)
	binary.LittleEndian.PutUint64(b[5:13], uint64(muxWindowHigh)<<32|uint64(delta))
	return s.writeRaw(b[:])
}

func muxTimestamp() []byte {
	// 原版时间戳固定 30 字节（9 位小数不裁剪，130 实测 "2026-12-21T08:02:25.236378632Z"）。
	return []byte(time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z07:00"))
}

func (s *muxSession) pingLoop() {
	// 建会话后立即发一次 PING（原版 130 实测：chan/file 命令后立刻收到 37B 时间戳帧）。
	if err := s.sendData(0, muxCtrlStream, muxTimestamp()); err != nil {
		s.shutdown()
		return
	}
	t := time.NewTicker(muxPingPeriod)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			if err := s.sendData(0, muxCtrlStream, muxTimestamp()); err != nil {
				s.shutdown()
				return
			}
		}
	}
}

func (s *muxSession) shutdown() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	streams := make([]*muxStream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	s.streams = map[uint32]*muxStream{}
	s.mu.Unlock()
	close(s.done)
	for _, st := range streams {
		st.markEOF()
	}
	_ = s.conn.Close()
	deleteClientMuxIf(s.clientID, s)
}

func (s *muxSession) getStream(sid uint32) *muxStream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams[sid]
}

func (s *muxSession) removeStream(sid uint32) {
	s.mu.Lock()
	delete(s.streams, sid)
	s.mu.Unlock()
}

func (s *muxSession) readLoop() {
	defer s.shutdown()
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(s.r, hdr[:]); err != nil {
			return
		}
		typ := hdr[0]
		sid := binary.LittleEndian.Uint32(hdr[1:5])
		switch typ {
		case 0, 3, 4, 8:
			var l [2]byte
			if _, err := io.ReadFull(s.r, l[:]); err != nil {
				return
			}
			n := int(binary.LittleEndian.Uint16(l[:]))
			payload := make([]byte, n)
			if _, err := io.ReadFull(s.r, payload); err != nil {
				return
			}
			switch typ {
			case 0: // PING → 回 PONG
				if err := s.sendData(8, sid, payload); err != nil {
					return
				}
			case 8: // PONG
			case 3, 4:
				if st := s.getStream(sid); st != nil {
					st.appendData(payload)
					_ = s.sendWindow(sid, uint32(n))
				}
			}
		case 1: // ACK
			if st := s.getStream(sid); st != nil {
				st.ackOne.Do(func() { close(st.ackCh) })
			}
		case 2: // 保留
		case 5:
			var v [8]byte
			if _, err := io.ReadFull(s.r, v[:]); err != nil {
				return
			}
		case 6: // 对端开流：服务端不处理（仅客户端发起）
		case 7: // FIN
			if st := s.getStream(sid); st != nil {
				st.markEOF()
			}
		default:
			return
		}
	}
}

func (st *muxStream) appendData(b []byte) {
	cp := make([]byte, len(b))
	copy(cp, b)
	st.mu.Lock()
	st.chunks = append(st.chunks, cp)
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *muxStream) bufLenLocked() int {
	n := 0
	for _, c := range st.chunks {
		n += len(c)
	}
	return n
}

func (st *muxStream) markEOF() {
	st.mu.Lock()
	st.eof = true
	st.mu.Unlock()
	st.cond.Broadcast()
}

func (st *muxStream) readFull(n int) ([]byte, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for st.bufLenLocked() < n {
		if st.eof || st.closed {
			return nil, errMuxClosed
		}
		st.cond.Wait()
	}
	out := make([]byte, n)
	off := 0
	for off < n {
		c := st.chunks[0]
		need := n - off
		if len(c) <= need {
			copy(out[off:], c)
			off += len(c)
			st.chunks = st.chunks[1:]
		} else {
			copy(out[off:], c[:need])
			st.chunks[0] = c[need:]
			off += need
		}
	}
	return out, nil
}

func (s *muxSession) openStream() (*muxStream, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, errMuxClosed
	}
	id := s.nextID
	s.nextID++
	st := &muxStream{s: s, id: id, ackCh: make(chan struct{})}
	st.cond = sync.NewCond(&st.mu)
	s.streams[id] = st
	s.mu.Unlock()

	if err := s.sendSmall(6, id); err != nil {
		s.removeStream(id)
		return nil, err
	}
	select {
	case <-st.ackCh:
	case <-s.done:
		return nil, errMuxClosed
	case <-time.After(muxOpenAckWait):
		s.removeStream(id)
		return nil, errors.New("open stream timeout")
	}
	return st, nil
}

// writeMessage 把 [u32 LE 长度][正文] 作为一条消息写入流（≤4085 分块，末块 type 3，其余 type 4）。
func (st *muxStream) writeMessage(body []byte) error {
	msg := make([]byte, 4+len(body))
	binary.LittleEndian.PutUint32(msg, uint32(len(body)))
	copy(msg[4:], body)
	for off := 0; off < len(msg); {
		n := len(msg) - off
		if n > muxFrameChunk {
			n = muxFrameChunk
		}
		typ := byte(4)
		if off+n == len(msg) {
			typ = 3
		}
		if err := st.s.sendData(typ, st.id, msg[off:off+n]); err != nil {
			return err
		}
		off += n
	}
	return nil
}

// readMessage 读取 [u32 LE 长度][正文] 消息。
func (st *muxStream) readMessage() ([]byte, error) {
	lh, err := st.readFull(4)
	if err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(lh)
	if n > muxReadMsgMaxLen {
		return nil, fmt.Errorf("message too large: %d", n)
	}
	return st.readFull(int(n))
}

// closeStream 发送 FIN 并移除流表项。
func (st *muxStream) closeStream() {
	st.mu.Lock()
	if !st.closed {
		st.closed = true
	}
	st.mu.Unlock()
	st.cond.Broadcast()
	st.s.removeStream(st.id)
	_ = st.s.sendSmall(7, st.id)
}

// ---- 全局会话表（原版 dat_1e356010 sync.Map，key=clientID）----

var clientMuxes sync.Map // map[int]*muxSession

// storeClientMux 复刻 LoadOrStore：已存在且未关闭 → 保留旧的并返回 false（调用方关闭新连接）。
func storeClientMux(clientID int, sess *muxSession) bool {
	for {
		v, loaded := clientMuxes.LoadOrStore(clientID, sess)
		if !loaded {
			return true
		}
		old := v.(*muxSession)
		if !old.isClosed() {
			return false
		}
		// 旧会话已关闭：替换
		if clientMuxes.CompareAndSwap(clientID, old, sess) {
			return true
		}
	}
}

func deleteClientMuxIf(clientID int, sess *muxSession) {
	if v, ok := clientMuxes.Load(clientID); ok && v == sess {
		clientMuxes.CompareAndDelete(clientID, sess)
	}
}

func lookupClientMux(id int) (*muxSession, error) {
	if id == 0 {
		return nil, errors.New("id error")
	}
	v, ok := clientMuxes.Load(id)
	if !ok {
		return nil, errMuxConn
	}
	s := v.(*muxSession)
	if s.isClosed() {
		return nil, errMuxClosed
	}
	return s, nil
}

// runClientMux 阻塞运行 chan/file 命令对应的 mux 会话，直到连接关闭。
func runClientMux(conn net.Conn, br *bufio.Reader, client *Client, l *Listener, kind string) {
	if client == nil || client.Id == 0 {
		_ = conn.Close()
		return
	}
	sess := newMuxSession(conn, br, client.Id)
	if !storeClientMux(client.Id, sess) {
		log.Printf("listener %d: client %d mux already exists, dropping new conn", l.Id, client.Id)
		_ = conn.Close()
		return
	}
	if kind == "file" {
		agentSessionSetFileMux(client.Id, sess)
	} else {
		agentSessionSetChanMux(client.Id, conn, sess)
	}
	setClientConnected(client, true)
	log.Printf("listener %d: client %d mux session started", l.Id, client.Id)
	<-sess.done
	setClientConnected(client, false)
	log.Printf("listener %d: client %d mux session ended", l.Id, client.Id)
}

// setClientConnected 更新客户端在线标记（mux/chan 会话建立时置 true、断开置 false；
// 130 原版 listen 模式：main 连接约 0.2s 后会被 agent 主动关闭，但 chan mux 存活期间
// Client.List 仍报 IsConnect=true，说明在线标记随 chan 会话维持）。
func setClientConnected(client *Client, v bool) {
	if client == nil || client.Id == 0 {
		return
	}
	appStore.mu.Lock()
	if c, ok := appStore.Clients[client.Id]; ok {
		c.IsConnect = v
		if v {
			c.Status = true
		}
		_ = appStore.saveClientRowLocked(c)
	}
	appStore.mu.Unlock()
}

// ---- 通用 agent RPC（GcweaW 0x1820680）与原始流（J3naZ4ZZ40U / D1VgUA）----
//
// GcweaW(id, connType, reqType, z1..z5)：按 clientID 找 mux 会话 → 开流 → 发 JSON 信封
// （{"ConnType":connType,"Host":"v","LocalProxy":false,"RemoteAddr":"v","Req":{...},"Option":...}）
// → 读一条 [u32 len][正文] 响应 → 关流。会话不存在返回 "connection error"（注意 id=0 也是这条）。
func muxSessionForID(id int) (*muxSession, error) {
	v, ok := clientMuxes.Load(id)
	if !ok {
		return nil, errMuxConn
	}
	s := v.(*muxSession)
	if s.isClosed() {
		return nil, errMuxClosed
	}
	return s, nil
}

func buildAgentEnvelope(connType, host, reqType, z1, z2, z3, z4, z5 string) ([]byte, error) {
	msg := fileReqEnvelope{
		ConnType:   connType,
		Host:       host,
		LocalProxy: false,
		RemoteAddr: "v",
		Req: fileReqInner{
			Pass: "v",
			Type: reqType,
			File: nil,
			Z1:   z1,
			Z2:   z2,
			Z3:   z3,
			Z4:   z4,
			Z5:   z5,
		},
		Option: fileReqOption{Timeout: fileRPCTimeoutNs},
	}
	return json.Marshal(&msg)
}

// gcweRPC 复刻 J30c5QDQ0w.GcweaW：返回 agent 原始正文（未去 ->| 包装）。
func gcweRPC(id int, connType, reqType, z1, z2, z3, z4, z5 string) (string, error) {
	sess, err := muxSessionForID(id)
	if err != nil {
		return "", err
	}
	st, err := sess.openStream()
	if err != nil {
		return "", err
	}
	defer st.closeStream()
	raw, err := buildAgentEnvelope(connType, "v", reqType, z1, z2, z3, z4, z5)
	if err != nil {
		return "", err
	}
	if err := st.writeMessage(raw); err != nil {
		return "", err
	}
	body, err := st.readMessage()
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// openRawLink 复刻 J3naZ4ZZ40U（terminal）与 D1VgUA（screen）：开流并发送信封后**不等待消息**，
// 把流交给调用方做原始双向转发。host 对 terminal 为 "v"，对 screen 为 quality。
func openRawLink(id int, connType, host, reqType, z1 string) (*muxStream, error) {
	sess, err := muxSessionForID(id)
	if err != nil {
		return nil, err
	}
	st, err := sess.openStream()
	if err != nil {
		return nil, err
	}
	raw, err := buildAgentEnvelope(connType, host, reqType, z1, "", "", "", "")
	if err != nil {
		st.closeStream()
		return nil, err
	}
	if err := st.writeMessage(raw); err != nil {
		st.closeStream()
		return nil, err
	}
	return st, nil
}

// writeRawStream 把原始字节写入流（≤4085 分块；非末块 type 4，末块 type 3）。
func (st *muxStream) writeRawStream(data []byte) error {
	for off := 0; off < len(data); {
		n := len(data) - off
		if n > muxFrameChunk {
			n = muxFrameChunk
		}
		typ := byte(4)
		if off+n == len(data) {
			typ = 3
		}
		if err := st.s.sendData(typ, st.id, data[off:off+n]); err != nil {
			return err
		}
		off += n
	}
	return nil
}

// readRawChunk 阻塞直到流上有新数据，返回下一个 DATA 帧携带的原始块（保持原版按块转发语义：
// WS/隧道对端每次收到一块；UDP 每条块对应一个数据报）。
func (st *muxStream) readRawChunk() ([]byte, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for len(st.chunks) == 0 {
		if st.eof || st.closed {
			return nil, errMuxClosed
		}
		st.cond.Wait()
	}
	c := st.chunks[0]
	st.chunks = st.chunks[1:]
	return c, nil
}
