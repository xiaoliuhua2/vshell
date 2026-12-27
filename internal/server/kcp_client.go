package server

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"time"
)

// Client.Add tp=kcp（原版 B5in4l3.RgWFXWJg 0x1630b20 的 kcp 分支 → BqA_voGhRxG.IZJ3ss 0x12121a0）：
//
// 130 抓包 + gdb 实测：
//   - 传输：KCP over UDP（kcp-go NewConn2，dataShards=10 parityShards=3，FEC 头 8B；抓包 flag=0x00f1 证实）；
//   - 加密：kcp-go NewSalsa20BlockCrypt，key = 参数 salt 原文（不足 32 字节零补齐！不是 md5hex）；
//     载荷 = 8B 随机 nonce + Salsa20(32B key, 8B nonce)(FEC头8B + KCP段)；ceiling 头部共 20+8=28 字节；
//   - 会话参数：stream=1、WndSize(1024,1024)、NoDelay(1,10,2,1)、ACKNoDelay=true、WriteDelay=false（IE0U6FJ）；
//   - 首次输出：KCP PUSH sn=0，payload = MD5("4.9.3") 的 32B ASCII（与 tcp/ws 的首帧相同）。
//   - 每次尝试 10s 超时（dialedLink 上 SetDeadline），3 次 × 10s。

const kcpDialMTUDefault = 1400

// dialKCPClient 拨号并按原版参数建 KCP 客户端会话（返回 *kcpSession 作 net.Conn 用）。
func dialKCPClient(host, salt string, timeout time.Duration) (*kcpSession, error) {
	raddr, err := net.ResolveUDPAddr("udp", host)
	if err != nil {
		return nil, err
	}
	// kcp-go NewConn2：新建 UDP socket 并随机 conv
	conn, err := net.ListenPacket("udp", "0.0.0.0:0")
	if err != nil {
		return nil, err
	}
	var cb [4]byte
	_, _ = rand.Read(cb[:])
	conv := binary.LittleEndian.Uint32(cb[:])
	if conv == 0 {
		conv = 0x12345678
	}
	// Salsa20 key：salt 原文，不足 32 补 0（kcp-go NewSalsa20BlockCrypt copy 行为）
	sb := make([]byte, 32)
	copy(sb, salt)
	block := newKCPSalsa20Crypt(sb)

	// 原版 IZJ3ss(0x12121a0) 传 dataShards=10, parityShards=3（抓包 FEC flag=0x00f1、fec 头 8B 证实）
	s := newKCPSession(conv, 10, 3, nil, conn, true, raddr, block)
	s.mu.Lock()
	s.kcp.SetMtu(kcpDialMTUDefault - s.headerSize) // kcp-go SetMtu(1400) 先减 headerSize(28)
	s.mu.Unlock()
	// kcp-go NewConn2 后的参数设置：原版 IE0U6FJ(0x153aaa0)
	s.SetStreamMode(true)
	s.SetWindowSize(1024, 1024)
	s.SetNoDelay(1, 10, 2, 1)
	s.SetACKNoDelay(true)
	s.SetWriteDelay(false)
	_ = s.SetDeadline(time.Now().Add(timeout))
	return s, nil
}
