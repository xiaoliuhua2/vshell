package server

import (
	"encoding/binary"
	"errors"
	"net/http"
	"path/filepath"
)

// DownloadController.Stage（0x1823960）与模板填充。
//
// 依据：静态/rea_server/stage.json（Kuna 伪代码）+ 静态/embed_fs/stage/*（embed.FS 切出）
// 并与 130 上运行中的原版服务逐字节对照。模板 stage/{mode}_{arch} 内有三处占位：
//   - 8 个连续 4 字节块 01 01 01 01 / 09 09 09 09 / 03 03 03 03 / 04 04 04 04 / 05.. / 06.. / 07.. / 08..
//     （共 32 字节，即 32 字节 host，按 4 字节切块逐个 bytes.ReplaceAll 替换；host 用 \0 右补齐）
//   - 2 字节端口占位 d9 03（0x03d9），替换为端口的 2 字节大端（bswap16）
// host/port 来源：**两种模式都取 ConnectAddr**（tcp→SplitHostPort；ws→url.Parse 后取 Host 再 SplitHostPort；
// 原版 stage 伪代码：tcp 分支 `A8mTY9Bz(ConnectAddr)`、ws 分支 `CmNg9Nw(ConnectAddr)`）。
// host 长度 > 32 或 SplitHostPort 失败 → "host format error"（unicorn 解出 0x185d5c0）。
// 非 tcp/ws → "Stage support TCP/WS only"；listener 不存在 → "not found"；模板缺失 → 透传 `open <path>: file does not exist`。
// 响应 filename 为模板 basename（如 tcp_linux_amd64）。

var (
	errHostTooLong = errors.New("host too long")

	stagePlaceholders = [8][]byte{
		{1, 1, 1, 1}, {9, 9, 9, 9}, {3, 3, 3, 3}, {4, 4, 4, 4},
		{5, 5, 5, 5}, {6, 6, 6, 6}, {7, 7, 7, 7}, {8, 8, 8, 8},
	}
	stagePortPlaceholder = []byte{0xd9, 0x03}
)

// padHost32 把 host 右侧补 \0 到 32 字节；超过 32 → "host too long"（原版 Z5jVEoB5SU7，130 实测文案）。
func padHost32(host string) ([]byte, bool) {
	if len(host) > 32 {
		return nil, false
	}
	b := make([]byte, 32)
	copy(b, host)
	return b, true
}

// fillStageTemplate 按 Stage 的替换规则填模板。
func fillStageTemplate(tmpl []byte, host string, port int) ([]byte, error) {
	h32, ok := padHost32(host)
	if !ok {
		return nil, errHostTooLong
	}
	out := tmpl
	for i := range stagePlaceholders {
		out = replaceAllBytes(out, stagePlaceholders[i], h32[i*4:i*4+4])
	}
	var be [2]byte
	binary.BigEndian.PutUint16(be[:], uint16(port))
	out = replaceAllBytes(out, stagePortPlaceholder, be[:])
	return out, nil
}

// replaceAllBytes 等价 bytes.ReplaceAll 的本地实现。
func replaceAllBytes(s, old, new []byte) []byte {
	if len(old) == 0 || len(s) == 0 {
		return s
	}
	var out []byte
	for {
		i := indexBytes(s, old)
		if i < 0 {
			if out == nil {
				return s
			}
			return append(out, s...)
		}
		out = append(out, s[:i]...)
		out = append(out, new...)
		s = s[i+len(old):]
	}
}

func indexBytes(s, sep []byte) int {
	if len(sep) == 0 {
		return 0
	}
	for i := 0; i+len(sep) <= len(s); i++ {
		if string(s[i:i+len(sep)]) == string(sep) {
			return i
		}
	}
	return -1
}

// setDownloadHeaders 输出原版下载响应头（字符串来自 unicorn 与 130 原版响应头实测）：
// Content-Disposition / Content-Type / Content-Transfer-Encoding / Cache-Control /
// Content-Description: File Transfer / Expires: 0 / Pragma: public。
func setDownloadHeaders(w http.ResponseWriter, filename string) {
	w.Header().Set("Content-Disposition", "attachment; filename="+filename)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Transfer-Encoding", "binary")
	w.Header().Set("Cache-Control", "must-revalidate")
	w.Header().Set("Content-Description", "File Transfer")
	w.Header().Set("Expires", "0")
	w.Header().Set("Pragma", "public")
}

func handleDownloadStage(c *Ctx) error {
	id := c.QInt("id")
	if id == 0 {
		c.Err("id is null")
		return nil
	}
	appStore.mu.RLock()
	l, ok := appStore.Listeners[id]
	appStore.mu.RUnlock()
	if !ok {
		c.Err("not found")
		return nil
	}
	if l.Mode != "tcp" && l.Mode != "ws" {
		c.Err("Stage support TCP/WS only")
		return nil
	}
	arch := c.QStr("arch")
	host, port, errMsg := listenerConnectHostPort(l)
	if errMsg != "" {
		c.Err(errMsg)
		return nil
	}
	name := "stage/" + l.Mode + "_" + arch
	tmpl, err := assetRead(name)
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	out, err := fillStageTemplate(tmpl, host, port)
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	writeDownload(c, filepath.Base(name), out)
	return nil
}
