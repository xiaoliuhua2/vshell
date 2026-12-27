package server

// Windows 终端流（Terminal.Ws）的 GBK/UTF-8 转码辅助：
//   - 浏览器 WebSocket 对 Text 帧做严格 UTF-8 校验（RFC6455），而 Windows cmd.exe 通过管道
//     输出的是 OEM 代码页（简体中文系统 CP936=GBK）字节；直接按 Text 帧转发会被浏览器断开
//     （Screenshot 里的 "connection has been terminated from the server-side"）。
//   - 因此对 OsName 为 windows_amd64 / windows_386 的客户端：
//       stream→WS：GBK 字节流按块解码为 UTF-8 文本（跨块拆分的双字节序列由 gbkStreamDecoder 暂存）；
//       WS→stream：浏览器发来的 UTF-8 文本编码回 GBK 字节后再写给 agent（cmd 才能正确接收中文）。

import (
	"strings"
	"sync"
)

// termOutputDecoder 是 Windows 终端输出（stream→WS）的自适应解码器：
//   - 新版自研 agent（ConPTY）：输出已是合法 UTF-8 + ANSI 序列 → 原样透传；
//   - 旧版自研 agent（裸管道 cmd）：输出是 OEM CP936(GBK) 字节 → 转 UTF-8；
//   - 原版 agent：ConPTY UTF-8 → 原样透传。
//
// 首次遇到非 ASCII 字节时判定模式（合法 UTF-8 → utf8 模式，否则 GBK 模式），之后固定。
type termOutputDecoder struct {
	mode    int    // 0=未知（仅见过 ASCII）、1=UTF-8 透传、2=GBK→UTF-8
	pending []byte // utf8 模式下半截的多字节序列 / gbk 模式下的半个双字节
	hasGBK  bool
	gbkPend byte
}

// Mode 返回当前识别到的模式（0=未知 / 1=UTF-8 透传 / 2=GBK→UTF-8）。
func (d *termOutputDecoder) Mode() int { return d.mode }

// Decode 解码一段输出字节，返回可安全发送的 UTF-8 文本（可能为空串）。
func (d *termOutputDecoder) Decode(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	switch d.mode {
	case 1:
		return d.decodeUTF8(b)
	case 2:
		return d.decodeGBK(b)
	}
	// 未知：先看是否含非 ASCII
	ascii := true
	for _, c := range b {
		if c >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return string(b)
	}
	// 拼接到开头第一个非 ASCII 处的判定窗口：
	//   - 纯 UTF-8（含 ANSI 序列）→ 透传；
	//   - GBK 高字节（0x81–0xFE）通常会立刻遇到非法续字节 → 转 GBK。
	// 注意不能把「块尾不完整」当成 UTF-8：GBK 单字节先到时也是“不完整前缀”，
	// 那样会在 GBK 模式下误判成 UTF-8。所以只在【已读部分可完整解码】时才判 UTF-8；
	// 若只是不完整，先暂存（最多 3 字节），等下一块补齐再判。
	probe := append(append([]byte(nil), d.pending...), b...)
	valid, incomplete := utf8Probe(probe)
	if valid {
		d.mode = 1
		d.pending = nil
		return d.decodeUTF8(probe)
	}
	if incomplete {
		d.pending = probe
		return ""
	}
	d.mode = 2
	d.pending = nil
	return d.decodeGBK(probe)
}

// utf8Probe 判断 buf 是否为（可能尾部不完整的）合法 UTF-8：
// valid=true 表示全部可解（incomplete=false）或尾部是合法前缀（incomplete=true）。
func utf8Probe(buf []byte) (valid, incomplete bool) {
	i := 0
	for i < len(buf) {
		c := buf[i]
		if c < 0x80 {
			i++
			continue
		}
		need := 0
		switch {
		case c&0xE0 == 0xC0:
			need = 2
		case c&0xF0 == 0xE0:
			need = 3
		case c&0xF8 == 0xF0:
			need = 4
		default:
			return false, false
		}
		if i+need > len(buf) {
			// 检查已到的续字节是否合法
			for j := i + 1; j < len(buf); j++ {
				if buf[j]&0xC0 != 0x80 {
					return false, false
				}
			}
			return false, true
		}
		for j := i + 1; j < i+need; j++ {
			if buf[j]&0xC0 != 0x80 {
				return false, false
			}
		}
		i += need
	}
	return true, false
}

// decodeUTF8 透传合法 UTF-8，块尾不完整序列暂存到下一块。
func (d *termOutputDecoder) decodeUTF8(b []byte) string {
	buf := append(append([]byte(nil), d.pending...), b...)
	d.pending = nil
	cut := len(buf)
	// 找尾部可能不完整的 UTF-8 序列起点
	for back := 1; back <= 3 && back <= len(buf); back++ {
		c := buf[len(buf)-back]
		if c < 0x80 {
			cut = len(buf)
			break
		}
		if c&0xC0 == 0x80 {
			continue // continuation byte
		}
		need := 0
		switch {
		case c&0xE0 == 0xC0:
			need = 2
		case c&0xF0 == 0xE0:
			need = 3
		case c&0xF8 == 0xF0:
			need = 4
		default:
			need = 1
		}
		if back < need {
			cut = len(buf) - back
		} else {
			cut = len(buf)
		}
		break
	}
	if cut < len(buf) {
		d.pending = append([]byte(nil), buf[cut:]...)
		buf = buf[:cut]
	}
	return string(buf)
}

func (d *termOutputDecoder) decodeGBK(b []byte) string {
	var src []byte
	if d.hasGBK {
		src = make([]byte, 0, len(b)+1)
		src = append(src, d.gbkPend)
		src = append(src, b...)
		d.hasGBK = false
	} else {
		src = b
	}
	var sb strings.Builder
	sb.Grow(len(src) * 3 / 2)
	for i := 0; i < len(src); {
		c := src[i]
		if c < 0x80 {
			sb.WriteByte(c)
			i++
			continue
		}
		if c >= 0x81 && c <= 0xFE {
			if i+1 >= len(src) {
				d.gbkPend = c
				d.hasGBK = true
				break
			}
			c2 := src[i+1]
			if c2 >= 0x40 && c2 <= 0xFE && c2 != 0x7F {
				off := gbkIndex(c, c2) * 2
				if off+2 <= len(gbkTable) {
					sb.WriteRune(rune(uint16(gbkTable[off]) | uint16(gbkTable[off+1])<<8))
					i += 2
					continue
				}
			}
			sb.WriteRune('\uFFFD')
			i++
			continue
		}
		sb.WriteRune('\uFFFD')
		i++
	}
	return sb.String()
}

// gbkStreamDecoder 支持分块输入的 GBK→UTF-8 解码：块尾若是半个双字节字符则暂存到下块。
type gbkStreamDecoder struct {
	pending byte
	hasPend bool
}

// Decode 把一段 GBK 字节解码为 UTF-8 字符串（非法序列按 U+FFFD，与 decodeGBK 一致）。
func (d *gbkStreamDecoder) Decode(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	var src []byte
	if d.hasPend {
		src = make([]byte, 0, len(b)+1)
		src = append(src, d.pending)
		src = append(src, b...)
		d.hasPend = false
	} else {
		src = b
	}
	var sb strings.Builder
	sb.Grow(len(src) * 3 / 2)
	for i := 0; i < len(src); {
		c := src[i]
		if c < 0x80 {
			sb.WriteByte(c)
			i++
			continue
		}
		if c >= 0x81 && c <= 0xFE {
			if i+1 >= len(src) {
				// 块边界：暂存 lead byte 等下一块
				d.pending = c
				d.hasPend = true
				break
			}
			c2 := src[i+1]
			if c2 >= 0x40 && c2 <= 0xFE && c2 != 0x7F {
				off := gbkIndex(c, c2) * 2
				if off+2 <= len(gbkTable) {
					sb.WriteRune(rune(uint16(gbkTable[off]) | uint16(gbkTable[off+1])<<8))
					i += 2
					continue
				}
			}
			sb.WriteRune('\uFFFD')
			i++
			continue
		}
		sb.WriteRune('\uFFFD')
		i++
	}
	return sb.String()
}

// Reset 清掉暂存的半个字符（流结束时调用）。
func (d *gbkStreamDecoder) Reset() { d.hasPend = false }

var (
	gbkEncOnce  sync.Once
	gbkEncTable map[rune][2]byte
)

// gbkEncodeTable 反向表：Unicode 码点 → 双字节 GBK（按 gbk_table.bin 全部 23940 项扫描）。
func gbkEncodeTable() map[rune][2]byte {
	gbkEncOnce.Do(func() {
		m := make(map[rune][2]byte, 24000)
		for b1 := 0x81; b1 <= 0xFE; b1++ {
			for b2 := 0x40; b2 <= 0xFE; b2++ {
				if b2 == 0x7F {
					continue
				}
				off := gbkIndex(byte(b1), byte(b2)) * 2
				if off+2 > len(gbkTable) {
					continue
				}
				r := rune(uint16(gbkTable[off]) | uint16(gbkTable[off+1])<<8)
				if r == 0xFFFD || r == 0 {
					continue
				}
				if _, ok := m[r]; !ok {
					m[r] = [2]byte{byte(b1), byte(b2)}
				}
			}
		}
		gbkEncTable = m
	})
	return gbkEncTable
}

// encodeGBK 把 UTF-8 字符串编码为 GBK 字节；无法映射的字符用 '?' 代替。
func encodeGBK(s string) []byte {
	tbl := gbkEncodeTable()
	out := make([]byte, 0, len(s))
	for _, r := range s {
		if r < 0x80 {
			out = append(out, byte(r))
			continue
		}
		if b, ok := tbl[r]; ok {
			out = append(out, b[0], b[1])
			continue
		}
		out = append(out, '?')
	}
	return out
}
