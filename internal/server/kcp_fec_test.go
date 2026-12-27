package server

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"
	"time"
)

// encodeLegacy 复刻原版 VShell 4.9.3 KCP encoder：不清 shardCache 尾部残留字节。
func encodeLegacy(enc *fecEncoder, b []byte, rto uint32) (ps [][]byte) {
	enc.markData(b[enc.headerOffset:])
	binary.LittleEndian.PutUint16(b[enc.payloadOffset:], uint16(len(b[enc.payloadOffset:])))
	sz := len(b)
	enc.shardCache[enc.shardCount] = enc.shardCache[enc.shardCount][:sz]
	copy(enc.shardCache[enc.shardCount][enc.payloadOffset:], b[enc.payloadOffset:])
	enc.shardCount++
	if sz > enc.maxSize {
		enc.maxSize = sz
	}
	now := time.Now().UnixMilli()
	if enc.shardCount == enc.dataShards {
		if now-enc.tsLatestPacket < int64(rto) {
			cache := enc.encodeCache
			for k := range cache {
				cache[k] = enc.shardCache[k][enc.payloadOffset:enc.maxSize]
			}
			if err := enc.codec.Encode(cache); err == nil {
				ps = enc.shardCache[enc.dataShards:]
				for k := range ps {
					enc.markParity(ps[k][enc.headerOffset:])
					ps[k] = ps[k][:enc.maxSize]
				}
			}
		} else {
			enc.next = (enc.next + uint32(enc.parityShards)) % enc.paws
		}
		enc.shardCount = 0
		enc.maxSize = 0
	}
	enc.tsLatestPacket = now
	return ps
}

func runFecRecoverCase(t *testing.T, ds, ps, groups int, legacy bool) {
	t.Helper()
	old := kcpFecLegacyPadDefault
	kcpFecLegacyPadDefault = legacy
	defer func() { kcpFecLegacyPadDefault = old }()
	const off = 20
	enc := newFECEncoder(ds, ps, off)
	dec := newFECDecoder(ds, ps)
	send := enc.encode
	if legacy {
		send = func(b []byte, rto uint32) [][]byte { return encodeLegacy(enc, b, rto) }
	}
	for g := 0; g < groups; g++ {
		packets := make([][]byte, ds)
		bodies := make([][]byte, ds)
		var parity [][]byte
		for i := 0; i < ds; i++ {
			// 变长：故意让相邻组同 slot 的数据长度差异大，触发残留 padding
			n := 30 + (i*97+g*53)%1100
			if (g+i)%17 == 0 {
				n = 12 + (g*7+i)%20
			}
			body := make([]byte, n)
			rand.Read(body)
			b := make([]byte, off+8+n)
			copy(b[off+8:], body)
			if p := send(b, 1000); len(p) > 0 {
				parity = append(parity, p...)
			}
			packets[i] = b
			bodies[i] = body
		}
		if len(parity) != ps {
			t.Fatalf("g%d parity %d != %d", g, len(parity), ps)
		}
		drop := map[int]bool{1: true, ds / 2: true, ds - 1: true}
		var rec [][]byte
		for i := 0; i < ds; i++ {
			if drop[i] {
				continue
			}
			rec = append(rec, dec.decode(fecPacket(packets[i][off:]))...)
		}
		for _, p := range parity {
			rec = append(rec, dec.decode(fecPacket(p[off:]))...)
		}
		if len(rec) != len(drop) {
			t.Fatalf("ds%d g%d recovered %d want %d", ds, g, len(rec), len(drop))
		}
		for _, r := range rec {
			sz := int(binary.LittleEndian.Uint16(r))
			if sz < 2 || sz > len(r) {
				t.Fatalf("ds%d g%d bad sz=%d len=%d", ds, g, sz, len(r))
			}
			body := r[2:sz]
			matched := false
			for i := range drop {
				if bytes.Equal(body, bodies[i]) {
					matched = true
					delete(drop, i)
					break
				}
			}
			if !matched {
				t.Fatalf("ds%d g%d recovered body mismatch len=%d", ds, g, len(body))
			}
		}
		if len(drop) != 0 {
			t.Fatalf("ds%d g%d missing %v", ds, g, drop)
		}
		// 本组剩余的 parity 不够再触发 decode；清空旧的 shardSet 组状态由 flush 处理
	}
}

func TestFECRecoverLegacyEncoder(t *testing.T) {
	runFecRecoverCase(t, 10, 3, 6, true)
	runFecRecoverCase(t, 150, 3, 2, true)
}

func TestFECRecoverCleanEncoder(t *testing.T) {
	runFecRecoverCase(t, 10, 3, 4, false)
	runFecRecoverCase(t, 150, 3, 2, false)
}
