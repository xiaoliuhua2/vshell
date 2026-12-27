package server

import (
	_ "embed"
	"encoding/binary"
	"strings"
	"vshell-rebuild/internal/resources"
)

// GBK → UTF-8 解码（对应原版 x4lvCy9Q.CYS4fCyQwJR.ConvertString("gbk", s)，
// 仅用于 Windows 客户端的 Terminal.Shell 输出/错误文本）。
//
// 表由 Python gbk 编解码器生成：lead 0x81..0xFE × trail 0x40..0xFE（跳过 0x7F），
// 每项 uint16 LE = Unicode 码点；无效为 U+FFFD。共 126×190=23940 项。
var gbkTable = resources.GBKTable

func gbkIndex(b1, b2 byte) int {
	return (int(b1)-0x81)*190 + (int(b2) - 0x40 - b2Skip(int(b2)))
}

func b2Skip(b int) int {
	if b > 0x7F {
		return 1
	}
	return 0
}

// decodeGBK 把 GBK 字节串转成 UTF-8 字符串（非法序列按 U+FFFD）。
func decodeGBK(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b) * 3 / 2)
	for i := 0; i < len(b); {
		c := b[i]
		if c < 0x80 {
			sb.WriteByte(c)
			i++
			continue
		}
		if c >= 0x81 && c <= 0xFE && i+1 < len(b) {
			c2 := b[i+1]
			if c2 >= 0x40 && c2 <= 0xFE && c2 != 0x7F {
				off := gbkIndex(c, c2) * 2
				if off+2 <= len(gbkTable) {
					r := rune(binary.LittleEndian.Uint16(gbkTable[off : off+2]))
					sb.WriteRune(r)
					i += 2
					continue
				}
			}
		}
		sb.WriteRune('\uFFFD')
		i++
	}
	return sb.String()
}
