package server

import (
	"bytes"
	"crypto/md5"
	crand "crypto/rand"
	"encoding/hex"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"sync"
	"testing"
	"time"
)

type lossyProxy struct {
	front *net.UDPConn // client -> here
	back  *net.UDPConn // -> server, replies come back here
	stop  chan struct{}
}

func startProxy(t *testing.T, serverAddr *net.UDPAddr, loss float64) (*lossyProxy, *net.UDPAddr) {
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	p := &lossyProxy{front: front, back: back, stop: make(chan struct{})}
	var clientAddr net.Addr
	var mu sync.Mutex
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			mu.Lock()
			clientAddr = from
			mu.Unlock()
			if mrand.Float64() < loss {
				continue
			}
			back.WriteToUDP(buf[:n], serverAddr)
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := back.ReadFromUDP(buf)
			if err != nil {
				return
			}
			mu.Lock()
			ca := clientAddr
			mu.Unlock()
			if ca == nil || mrand.Float64() < loss {
				continue
			}
			front.WriteToUDP(buf[:n], ca.(*net.UDPAddr))
		}
	}()
	return p, front.LocalAddr().(*net.UDPAddr)
}

func setupKCPPair(t *testing.T, loss float64) (client *kcpSession, srvCh chan *kcpSession, cleanup func()) {
	t.Helper()
	sum := md5.Sum([]byte("testsalt"))
	block, err := newKCPBlockCrypt([]byte(hex.EncodeToString(sum[:])))
	if err != nil {
		t.Fatal(err)
	}
	kl, err := newKCPListener("127.0.0.1:0", block, kcpRemoteDiagShards, kcpRemoteParityShards)
	if err != nil {
		t.Fatal(err)
	}
	srvCh = make(chan *kcpSession, 1)
	go func() {
		s, err := kl.AcceptKCP()
		if err == nil {
			s.SetStreamMode(true)
			s.SetWindowSize(1024, 1024)
			s.SetNoDelay(1, 10, 2, 1)
			s.SetACKNoDelay(true)
			s.SetWriteDelay(false)
			srvCh <- s
		}
	}()
	var target *net.UDPAddr
	var px *lossyProxy
	if loss > 0 {
		px, target = startProxy(t, kl.Addr().(*net.UDPAddr), loss)
	} else {
		target = kl.Addr().(*net.UDPAddr)
	}
	cconn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	cli := newKCPSession(0x778899aa, kcpRemoteDiagShards, kcpRemoteParityShards, nil, cconn, true, target, block)
	cli.SetStreamMode(true)
	cli.SetWindowSize(1024, 1024)
	cli.SetNoDelay(1, 10, 2, 1)
	cli.SetACKNoDelay(true)
	cli.SetWriteDelay(false)
	cleanup = func() {
		select {
		case s := <-srvCh:
			s.Close()
		default:
		}
		cli.Close()
		kl.Close()
		if px != nil {
			px.front.Close()
			px.back.Close()
		}
	}
	return cli, srvCh, cleanup
}

func TestKCPTransfer(t *testing.T) {
	oldLegacy := kcpFecLegacyPadDefault
	kcpFecLegacyPadDefault = false // 本测试两端都用修复后的 encoder（清 padding）
	defer func() { kcpFecLegacyPadDefault = oldLegacy }()
	for _, tc := range []struct {
		loss   float64
		rounds int
	}{{0.02, 3}, {0.05, 3}, {0.10, 2}} {
		for round := 0; round < tc.rounds; round++ {
			cli, srvCh, cleanup := setupKCPPair(t, tc.loss)
			data := make([]byte, 3000000)
			crand.Read(data[:])
			go func() {
				off := 0
				for off < len(data) {
					n := 32768
					if off+n > len(data) {
						n = len(data) - off
					}
					if _, err := cli.Write(data[off : off+n]); err != nil {
						fmt.Println("write err", err)
						return
					}
					off += n
				}
			}()
			var srv *kcpSession
			select {
			case srv = <-srvCh:
			case <-time.After(5 * time.Second):
				t.Fatalf("loss %.2f round %d accept timeout", tc.loss, round)
			}
			got := make([]byte, 0, len(data))
			buf := make([]byte, 32768)
			for len(got) < len(data) {
				n, err := srv.Read(buf)
				if err != nil {
					t.Fatalf("loss %.2f round %d read err at %d: %v", tc.loss, round, len(got), err)
				}
				got = append(got, buf[:n]...)
			}
			if !bytes.Equal(got, data) {
				d := 0
				for d < len(data) && d < len(got) && got[d] == data[d] {
					d++
				}
				t.Fatalf("loss %.2f round %d mismatch at %d (got len %d)", tc.loss, round, d, len(got))
			}
			t.Logf("loss %.2f round %d ok", tc.loss, round)
			cleanup()
		}
	}
}
