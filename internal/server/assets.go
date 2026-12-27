package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// assetsDir 指向随项目分发的资源目录（assets/embed_fs），含：
//
//	stage/ (16) stageless/ (44) shellcode/ (16) dll/ (10) script/ (3) bin/ (1)
//
// 由 中间脚本/13_extract_embed.py（解析 embed.file 表）得到。
var assetsDir = "assets/embed_fs"

// assetRead 读取内嵌模板。错误文案与原版 embed.FS.ReadFile 对齐：
// 模板不存在时原版返回 "open <name>: file does not exist"（130 原版实测）。
func assetRead(name string) ([]byte, error) {
	if assetsDir == "" {
		return nil, fmt.Errorf("open %s: file does not exist", name)
	}
	b, err := os.ReadFile(filepath.Join(assetsDir, filepath.FromSlash(name)))
	if err != nil {
		if os.IsNotExist(err) {
			full := filepath.Join(assetsDir, filepath.FromSlash(name))
			var cands []string
			if strings.HasPrefix(name, "dll/") && !strings.HasSuffix(name, ".dll") {
				cands = append(cands, full+".dll")
			} else if !strings.HasSuffix(name, ".exe") && !strings.HasSuffix(name, ".dll") &&
				!strings.HasSuffix(name, ".bin") && !strings.HasSuffix(name, ".c") && !strings.HasSuffix(name, ".txt") {
				cands = append(cands, full+".exe", full+".dll")
			}
			for _, c := range cands {
				if b2, err2 := os.ReadFile(c); err2 == nil {
					return b2, nil
				}
			}
			return nil, fmt.Errorf("open %s: file does not exist", name)
		}
		return nil, err
	}
	return b, nil
}
