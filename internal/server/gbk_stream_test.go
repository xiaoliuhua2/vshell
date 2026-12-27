package server

import (
	"testing"
)

func TestGBKStreamDecoderChunkBoundary(t *testing.T) {
	raw := []byte("中文测试ABC") // GBK
	// 先转成 GBK 字节：使用 encodeGBK 自校验
	enc := encodeGBK("中文测试ABC")
	if len(enc) != 8+3 {
		t.Fatalf("encode len %d", len(enc))
	}
	// 逐字节喂入，必须能正确还原（跨块半个字符）
	var d gbkStreamDecoder
	var out string
	for i := 0; i < len(enc); i++ {
		out += d.Decode(enc[i : i+1])
	}
	if out != "中文测试ABC" {
		t.Fatalf("decoded %q", out)
	}
	_ = raw
}

func TestGBKEncodeDecodeRoundTrip(t *testing.T) {
	s := "你好世界，终端测试！abc123"
	enc := encodeGBK(s)
	if got := decodeGBK(enc); got != s {
		t.Fatalf("roundtrip got %q want %q", got, s)
	}
}

func TestTermOutputDecoderModes(t *testing.T) {
	// ASCII 先行 + 后续 UTF-8 中文：进入 utf8 模式后原样透传
	var d termOutputDecoder
	if s := d.Decode([]byte("C://>abc/r/n")); s != "C://>abc/r/n" {
		t.Fatalf("ascii %q", s)
	}
	utf := []byte("版本 10.0")
	// 故意在 UTF-8 多字节中间切块，必须拼回完整字符
	var out string
	out += d.Decode(utf[:2])
	out += d.Decode(utf[2:3])
	out += d.Decode(utf[3:])
	if out != string(utf) {
		t.Fatalf("utf8 chunked got %q", out)
	}
	// GBK 模式：ASCII 后遇到 GBK 双字节必须转 UTF-8
	var g termOutputDecoder
	g.Decode([]byte("abc"))
	gbk := encodeGBK("中文")
	if s := g.Decode(gbk[:1]) + g.Decode(gbk[1:2]) + g.Decode(gbk[2:]); s != "中文" {
		t.Fatalf("gbk chunked got %q", s)
	}
}
