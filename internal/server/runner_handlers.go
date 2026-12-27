package server

import (
	"io"
	"os"
	"path/filepath"
)

// RunnerController.List / Upload 是服务端本地 ./plugins 目录操作（不需要 agent 通道）：
//   - List（0x18349e0.c）：os.Open("./plugins") → Readdir(-1) → [{id:i, name:entry.Name()}, ...]（JsonOkResult 数组）
//   - Upload（0x1835be0.c）：FormFile("file") → OpenFile("./plugins/"+filename, O_RDWR|O_CREAT|O_TRUNC, 0666)
//     分块复制（1MB）→ JsonOkMessage("success")；错误透传 os 错误（如 "open ./plugins/x: permission denied"）。
// 依据：Kuna 伪代码 + 130 原版实测（/api/runner/list 输出 [{id,name}]；上传因 plugins 属 root 得到
// "open ./plugins/zz_probe.txt: permission denied"）。RunPlugin 见 agent_api_handlers.go。

func init() {
	register("RunnerController", "List", handleRunnerList)
	register("RunnerController", "Upload", handleRunnerUpload)
}

func handleRunnerList(c *Ctx) error {
	f, err := os.Open("./plugins")
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	defer f.Close()
	infos, err := f.Readdir(-1)
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	list := make([]map[string]any, 0, len(infos))
	for i, fi := range infos {
		list = append(list, map[string]any{"id": i, "name": fi.Name()})
	}
	c.OK(list)
	return nil
}

func handleRunnerUpload(c *Ctx) error {
	if err := c.R.ParseMultipartForm(32 << 20); err != nil {
		c.Err(err.Error())
		return nil
	}
	file, hdr, err := c.R.FormFile("file")
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	defer file.Close()
	dstPath := filepath.Join("./plugins/", hdr.Filename)
	dst, err := os.OpenFile(dstPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0666)
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	defer dst.Close()
	if _, err := io.Copy(dst, file); err != nil {
		c.Err(err.Error())
		return nil
	}
	c.OKMessage("success")
	return nil
}
