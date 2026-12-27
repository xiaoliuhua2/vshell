package server

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// FileController 全部 16 个 handler（原版 J30c5QDQ0w.(*FileController)），
// 走 mrQbkP mux 会话上的 JSON RPC（见 file_rpc.go）。
// 行为依据：130 原版 + 真 agent 的 MITM 抓包、动态接口探测与 Kuna 伪代码（handlers_all/0x182b6e0…）。
// 响应约定：JsonOkResult / JsonOkMessage("success")；错误 JsonErr(msg)；分页等由前端处理（Ls 返回全量 items+total）。

func init() {
	register("FileController", "Getdisk", handleFileGetdisk)
	register("FileController", "Ls", handleFileLs)
	register("FileController", "Cat", handleFileCat)
	register("FileController", "Touch", handleFileTouch)
	register("FileController", "Edit", handleFileEdit)
	register("FileController", "Mkdir", handleFileMkdir)
	register("FileController", "Mv", handleFileMv)
	register("FileController", "Modifytime", handleFileModifytime)
	register("FileController", "Rm", handleFileRm)
	register("FileController", "RmList", handleFileRmList)
	register("FileController", "Wget", handleFileWget)
	register("FileController", "Upload", handleFileUpload)
	register("FileController", "DownloadToServer", handleFileDownloadToServer)
	register("FileController", "GetDownloadPer", handleFileGetDownloadPer)
	register("FileController", "DownloadToBrowser", handleFileDownloadToBrowser)
	register("FileController", "DownloadToOSS", handleFileDownloadToOSS)
}

type fileItem struct {
	Name  string `json:"name"`
	IsDir bool   `json:"isDir"`
	Time  string `json:"time"`
	Mode  string `json:"mode"`
	Size  int64  `json:"size"`
}

// fileJoin 复刻原版 path + "/" + target 的拼法（不 Clean；target 为空时保留尾斜杠）。
func fileJoin(dir, name string) string {
	return dir + "/" + name
}

func fileErr(c *Ctx, err error) {
	c.Err(err.Error())
}

// Getdisk（0x182b6e0）：RPC A，Z1=""；响应 "\t" 分割，第 2 字段为盘符列表：
//   - "/" → 单个 "/"；
//   - 否则按 ":" 分拆（Windows agent 返回 "C:D:E:F:" 或 "C:D:E:F"），空段跳过，每项格式 "%s:/"。
//     （130 oracle 用假 agent 响应 "	C:D:E:F:/tWindows/tu" 实测：返回 C:/、D:/、E:/、F:/ 四项；
//     逗号不参与分拆——"	C,D,E,F	..." 原版返回单项 "C,D,E,F:/"。）
func handleFileGetdisk(c *Ctx) error {
	id := c.Int("id")
	resp, err := fileRPCText(id, "A", nil, "", "", "", "", "")
	if err != nil {
		fileErr(c, err)
		return nil
	}
	parts := strings.Split(resp, "\t")
	var items []fileItem
	if len(parts) >= 2 {
		drives := parts[1]
		if drives != "/" {
			for _, dv := range strings.Split(drives, ":") {
				if dv == "" {
					continue
				}
				items = append(items, fileItem{Name: fmt.Sprintf("%s:/", dv), IsDir: true, Time: "0", Mode: "0", Size: 0})
			}
		} else {
			items = append(items, fileItem{Name: "/", IsDir: true, Time: "0", Mode: "0", Size: 0})
		}
	}
	c.OK(items)
	return nil
}

// Ls（0x182bc80）：RPC B，Z1=path；每行 "name\ttime\tsize\tmode\n"，目录带尾 "/"。
// 不分页：返回全部 items 与 total（前端自己分页；page/pageSize 被忽略，130 实测）。
func handleFileLs(c *Ctx) error {
	id := c.Int("id")
	if id == 0 {
		c.Err("id error")
		return nil
	}
	resp, err := fileRPCText(id, "B", nil, c.Str("path"), "", "", "", "")
	if err != nil {
		fileErr(c, err)
		return nil
	}
	items := make([]fileItem, 0)
	for _, ln := range strings.Split(resp, "\n") {
		if ln == "" {
			continue
		}
		f := strings.Split(ln, "\t")
		if len(f) < 4 {
			continue
		}
		name := f[0]
		isDir := strings.HasSuffix(name, "/")
		if isDir {
			name = strings.TrimSuffix(name, "/")
		}
		sz, _ := strconv.ParseInt(f[2], 10, 64)
		items = append(items, fileItem{Name: name, IsDir: isDir, Time: f[1], Mode: f[3], Size: sz})
	}
	c.OK(map[string]any{"items": items, "total": len(items)})
	return nil
}

// Cat（0x182d660）：参数 id/path/target，Z1=path+"/"+target；响应即文件内容。
func handleFileCat(c *Ctx) error {
	id := c.Int("id")
	if id == 0 {
		c.Err("id error")
		return nil
	}
	z1 := fileJoin(c.Str("path"), c.Str("target"))
	resp, err := fileRPCText(id, "C", nil, z1, "", "", "", "")
	if err != nil {
		fileErr(c, err)
		return nil
	}
	c.OK(map[string]any{"content": resp})
	return nil
}

// fileWriteOp 统一 D（写文件：touch 空内容 / edit 带 content）。
func fileWriteOp(c *Ctx, content string) {
	id := c.Int("id")
	if id == 0 {
		c.Err("id error")
		return
	}
	z1 := fileJoin(c.Str("path"), c.Str("target"))
	resp, err := fileRPCText(id, "D", nil, z1, content, "", "", "")
	if err != nil {
		fileErr(c, err)
		return
	}
	if resp != "1" {
		c.Err(resp)
		return
	}
	c.OKMessage("success")
}

func handleFileTouch(c *Ctx) error { fileWriteOp(c, ""); return nil }
func handleFileEdit(c *Ctx) error  { fileWriteOp(c, c.Str("content")); return nil }

// Mkdir（J）：Z1=path+"/"+target。
func handleFileMkdir(c *Ctx) error {
	id := c.Int("id")
	if id == 0 {
		c.Err("id error")
		return nil
	}
	resp, err := fileRPCText(id, "J", nil, fileJoin(c.Str("path"), c.Str("target")), "", "", "", "")
	if err != nil {
		fileErr(c, err)
		return nil
	}
	if resp != "1" {
		c.Err(resp)
		return nil
	}
	c.OKMessage("success")
	return nil
}

// Mv（I）：Z1=path+"/"+target，Z2=path+"/"+to。
func handleFileMv(c *Ctx) error {
	id := c.Int("id")
	if id == 0 {
		c.Err("id error")
		return nil
	}
	p := c.Str("path")
	resp, err := fileRPCText(id, "I", nil, fileJoin(p, c.Str("target")), fileJoin(p, c.Str("to")), "", "", "")
	if err != nil {
		fileErr(c, err)
		return nil
	}
	if resp != "1" {
		c.Err(resp)
		return nil
	}
	c.OKMessage("success")
	return nil
}

// Modifytime（K）：Z1=path+"/"+target，Z2=time。
func handleFileModifytime(c *Ctx) error {
	id := c.Int("id")
	if id == 0 {
		c.Err("id error")
		return nil
	}
	resp, err := fileRPCText(id, "K", nil, fileJoin(c.Str("path"), c.Str("target")), c.Str("time"), "", "", "")
	if err != nil {
		fileErr(c, err)
		return nil
	}
	if resp != "1" {
		c.Err(resp)
		return nil
	}
	c.OKMessage("success")
	return nil
}

// Rm（E）：Z1=path+"/"+target。130 实测：文件不存在 agent 也返回 1 → success。
func handleFileRm(c *Ctx) error {
	id := c.Int("id")
	if id == 0 {
		c.Err("id error")
		return nil
	}
	resp, err := fileRPCText(id, "E", nil, fileJoin(c.Str("path"), c.Str("target")), "", "", "", "")
	if err != nil {
		fileErr(c, err)
		return nil
	}
	if resp != "1" {
		c.Err(resp)
		return nil
	}
	c.OKMessage("success")
	return nil
}

// ctxStrList 读 name 字段（字符串或数组），对应原版 JsonGetStrList。
func ctxStrList(c *Ctx, key string) []string {
	v, ok := c.params[key]
	if !ok {
		return nil
	}
	switch x := v.(type) {
	case []any:
		out := make([]string, 0, len(x))
		for _, it := range x {
			out = append(out, asString(it))
		}
		return out
	case []string:
		return x
	case string:
		if x == "" {
			return nil
		}
		return []string{x}
	default:
		s := asString(v)
		if s == "" {
			return nil
		}
		return []string{s}
	}
}

// RmList（0x182d380）：参数 id/path/name(list)；逐个文件发 E RPC（原版并发，这里顺序），最后 success。
func handleFileRmList(c *Ctx) error {
	id := c.Int("id")
	if id == 0 {
		c.Err("id error")
		return nil
	}
	names := ctxStrList(c, "name")
	if len(names) == 0 {
		c.OKMessage("success")
		return nil
	}
	if _, err := lookupClientMux(id); err != nil {
		fileErr(c, err)
		return nil
	}
	p := c.Str("path")
	var wg sync.WaitGroup
	for _, n := range names {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			_, _ = fileRPC(id, "E", nil, fileJoin(p, name), "", "", "", "")
		}(n)
	}
	wg.Wait()
	c.OKMessage("success")
	return nil
}

// urlBase 取 URL 路径最后一段（Wget 保存文件名）。
func urlBase(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return path.Base(raw)
	}
	b := path.Base(u.Path)
	if b == "/" || b == "." {
		return ""
	}
	return b
}

// Wget（L）：前端把下载链接放在 target；Z1=url，Z2=path+"/"+url 最后一段。
func handleFileWget(c *Ctx) error {
	id := c.Int("id")
	if id == 0 {
		c.Err("id error")
		return nil
	}
	rawURL := c.Str("target")
	z2 := fileJoin(c.Str("path"), urlBase(rawURL))
	resp, err := fileRPCText(id, "L", nil, rawURL, z2, "", "", "")
	if err != nil {
		fileErr(c, err)
		return nil
	}
	if resp != "1" {
		c.Err(resp)
		return nil
	}
	c.OKMessage("success")
	return nil
}

type fileUploadResp struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Url     string `json:"url"`
}

// Upload（0x182ee00）：multipart 表单（字段 id/path/file）；按 1MB 分块 base64 放 Req.File 发送（Z2 恒空，
// 130 实测 1.3MB → 2 个 Upload RPC，File 长度分别为 1048576/251424 字节的 base64）。
// 响应包络是自定义三字段：{"code":0,"message":"success","url":"<路径>"}。
func handleFileUpload(c *Ctx) error {
	if err := c.R.ParseMultipartForm(32 << 20); err != nil {
		c.Err(err.Error())
		return nil
	}
	id, _ := strconv.Atoi(c.R.FormValue("id"))
	dirPath := c.R.FormValue("path")
	file, hdr, err := c.R.FormFile("file")
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	defer file.Close()
	if id == 0 {
		// 原版 GetIntNoErr 容错，GcweaW(0) 报 id error；先检查连接避免读完文件后失败
		// （仍在校验前读完内容？为保持行为一致这里直接返回 id error）。
		c.Err("id error")
		return nil
	}
	dst := fileJoin(dirPath, hdr.Filename)
	const chunk = 1 << 20
	buf := make([]byte, chunk)
	for {
		n, rerr := io.ReadFull(file, buf)
		if n > 0 {
			b64 := base64.StdEncoding.EncodeToString(buf[:n])
			resp, err := fileRPCText(id, "Upload", b64, dst, "", "", "", "")
			if err != nil {
				fileErr(c, err)
				return nil
			}
			if resp != "1" {
				c.Err(resp)
				return nil
			}
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
		if rerr != nil {
			c.Err(rerr.Error())
			return nil
		}
	}
	writeJSON(c.W, http.StatusOK, fileUploadResp{Code: 0, Message: "success", Url: dst})
	return nil
}

// downloadDir 复刻原版下载目录：<程序目录>/download（130 原版为 /opt/vshell/download，v_linux_amd64 所在目录）。
func downloadDir() string {
	exe, err := os.Executable()
	if err == nil {
		return filepath.Join(filepath.Dir(exe), "download")
	}
	wd, _ := os.Getwd()
	return filepath.Join(wd, "download")
}

func downloadClientDir(id int) string {
	return filepath.Join(downloadDir(), strconv.Itoa(id))
}

func downloadClientPath(id int, target string) string {
	return filepath.Join(downloadClientDir(id), target)
}

// DownloadToServer（0x182f400）：把 agent 上 path/target 文件按 1MB 偏移逐块拉回写
// <exe>/download/<id>/<target>（130 实测：先建目录（os.Mkdir 单级）→ OpenFile → GcweaW(id) →
// 循环 RPC "Download" Z1=path+"/"+target Z2=offset(0,1048576,...)，响应 "<--end" 结束）。
func handleFileDownloadToServer(c *Ctx) error {
	id := c.Int("id")
	dirPath := c.Str("path")
	target := c.Str("target")

	dir := downloadClientDir(id)
	if _, err := os.Stat(dir); err != nil {
		_ = os.Mkdir(dir, 0755) // 原版单级 Mkdir（父目录不存在时忽略错误，130 实测）
	}
	dest := filepath.Join(dir, target)
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0755)
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	defer f.Close()

	if id == 0 {
		c.Err("id error")
		return nil
	}
	if _, err := lookupClientMux(id); err != nil {
		fileErr(c, err)
		return nil
	}
	src := fileJoin(dirPath, target)
	for off := int64(0); ; off += 0x100000 {
		body, err := fileRPC(id, "Download", nil, src, strconv.FormatInt(off, 10), "", "", "")
		if err != nil {
			fileErr(c, err)
			return nil
		}
		if string(body) == "<--end" {
			break
		}
		if _, err := f.Write(body); err != nil {
			c.Err(err.Error())
			return nil
		}
	}
	c.OKMessage("success")
	return nil
}

// GetDownloadPer（0x18300a0）：stat <exe>/download/<id>/<target>，pre = size*100/sizeParam（sizeParam<=0 → 100）。
func handleFileGetDownloadPer(c *Ctx) error {
	id, _ := strconv.Atoi(c.Str("id"))
	target := c.Str("target")
	size := c.Int("size")
	if size <= 0 {
		c.OK(map[string]any{"pre": 100})
		return nil
	}
	p := downloadClientPath(id, target)
	fi, err := os.Stat(p)
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	pre := int(fi.Size() * 100 / int64(size))
	c.OK(map[string]any{"pre": pre})
	return nil
}

// DownloadToBrowser（0x1830480）：GET ?id=&target=；设置与原版一致的下载头后用 http.ServeFile 发文件
// （target 空 → 目录列表；含 ".." → 404；文件缺失 → 404；头：Content-Disposition attachment; filename=<basename>）。
func handleFileDownloadToBrowser(c *Ctx) error {
	id, _ := strconv.Atoi(c.Str("id"))
	target := c.Str("target")
	if strings.Contains(target, "..") {
		http.NotFound(c.W, c.R)
		return nil
	}
	p := downloadClientPath(id, target)
	name := filepath.Base(p)
	c.W.Header().Set("Content-Type", "application/octet-stream")
	c.W.Header().Set("Content-Disposition", "attachment; filename="+name)
	c.W.Header().Set("Content-Transfer-Encoding", "binary")
	c.W.Header().Set("Cache-Control", "must-revalidate")
	c.W.Header().Set("Content-Description", "File Transfer")
	c.W.Header().Set("Expires", "0")
	c.W.Header().Set("Pragma", "public")
	http.ServeFile(c.W, c.R, p)
	return nil
}

// DownloadToOSS（0x18306c0）：参数 id/path/target + Endpoint/AccessKeyId/AccessKeySecret/BucketName；
// RPC "OSS" Z1=Endpoint Z2=AccessKeyId Z3=AccessKeySecret Z4=BucketName Z5=path+"/"+target；结果 "1" → success。
func handleFileDownloadToOSS(c *Ctx) error {
	id := c.Int("id")
	if id == 0 {
		c.Err("id error")
		return nil
	}
	// 与原版一致：BucketName 长度不在 [3-63] 时服务端本地预校验拦截，不发请求/RPC
	bucket := c.Str("BucketName")
	if len(bucket) < 3 || len(bucket) > 63 {
		c.Err(fmt.Sprintf("bucket name %s len is between [3-63],now is %d", bucket, len(bucket)))
		return nil
	}
	z5 := fileJoin(c.Str("path"), c.Str("target"))
	resp, err := fileRPCText(id, "OSS", nil,
		c.Str("Endpoint"), c.Str("AccessKeyId"), c.Str("AccessKeySecret"), c.Str("BucketName"), z5)
	if err != nil {
		fileErr(c, err)
		return nil
	}
	if resp != "1" {
		c.Err("fail")
		return nil
	}
	c.OKMessage("success")
	return nil
}
