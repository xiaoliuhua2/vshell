package server

import (
	"crypto/subtle"
	"encoding/base64"
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"vshell-rebuild/internal/resources"
)

// 内嵌资源由 internal/resources 提供（web 前端 / 菜单 / 404 页）。
var (
	webFiles     = resources.WebFiles
	menuGenJSON  = resources.MenuGenJSON
	beego404HTML = resources.Beego404HTML
)

var routeTable = map[string]HandlerFunc{}

// register 模拟 beego v1 的 AutoPrefix 注册：
// 控制器名去掉 "Controller" 后缀转小写，方法名转小写，拼成 "<controller>/<method>"。
// 例如 ClientController.List -> client/list -> URL /api/client/list。
func register(controller, method string, h HandlerFunc) {
	c := strings.TrimSuffix(controller, "Controller")
	key := strings.ToLower(c + "/" + method)
	routeTable[key] = h
}

// app 持有静态资源根。
type app struct {
	web fs.FS // web 目录（embed 或本地磁盘）
}

func newApp(webDir string) (*app, error) {
	if webDir != "" {
		return &app{web: os.DirFS(webDir)}, nil
	}
	sub, err := fs.Sub(webFiles, "web")
	if err != nil {
		return nil, err
	}
	return &app{web: sub}, nil
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if strings.HasPrefix(p, "/api/") {
		rest := strings.TrimPrefix(p, "/api/")
		// 原版只有以下精确路由（大小写敏感、无尾斜杠）：/api/login、/api/logout、/api/getUserInfo
		// 以及 AutoPrefix 的 /api/<controller>/<method>（全小写）。
		switch rest {
		case "login":
			a.dispatch(w, r, "login/login", false)
			return
		case "logout":
			a.dispatch(w, r, "login/logout", false)
			return
		case "getUserInfo":
			a.serveAuthed(w, r, handleGetUserInfo)
			return
		}
		if _, ok := routeTable[rest]; ok {
			a.dispatch(w, r, rest, true)
			return
		}
		// 未匹配的 /api/... 与原版其他未匹配路径一致：GET 空 404 / 非 GET beego 2001B 404 页
		// （原版没有 /api/getPermCode、/api/getMenuList 路由）。
		a.serveStatic(w, r)
		return
	}
	// 130/Kali 实测：原版只有 /api/* 路径（根级 /login、/getUserInfo、/getPermCode、/getMenuList 均 404）。
	a.serveStatic(w, r)
}

// attachUser 按原版规则解析 JWT：
//   - 取 Token 请求头（去首尾空白，不做 Bearer 剥离）；为空时取 URL query 的 token（区分大小写）；
//   - 两者都为空 → (false,false) → HTTP 401 空响应；
//   - 取值非空但验签/过期失败 → (true,false) → HTTP 200 {"code":401,"result":null}；
//   - 头与 query 同时存在时以请求头为准（Kali 实测 bad header + good query 返回 code 401）。
func attachUser(c *Ctx) (present bool, valid bool) {
	tok := strings.TrimSpace(c.R.Header.Get("Token"))
	if tok == "" {
		tok = strings.TrimSpace(c.R.URL.Query().Get("token"))
	}
	if tok == "" {
		return false, false
	}
	claims, err := parseToken(tok)
	if err != nil {
		return true, false
	}
	c.User = &User{TokenType: claims.TokenType, JTI: claims.JTI, USERID: claims.UserID, ROLEID: claims.RoleID, UserName: claims.UserName}
	return true, true
}

func (a *app) serveAuthed(w http.ResponseWriter, r *http.Request, h HandlerFunc) {
	c := &Ctx{W: w, R: r, params: parseParams(r), q: parseQueryOnly(r)}
	present, valid := attachUser(c)
	if !valid {
		if present {
			writeTokenInvalid(w)
		} else {
			writeUnauthorized(w)
		}
		return
	}
	if err := h(c); err != nil {
		writeJSON(w, http.StatusOK, apiResponse{Code: -1, Message: err.Error()})
	}
}

func (a *app) dispatch(w http.ResponseWriter, r *http.Request, key string, needAuth bool) {
	h, ok := routeTable[key]
	if !ok {
		a.serveStatic(w, r)
		return
	}
	c := &Ctx{W: w, R: r, params: parseParams(r), q: parseQueryOnly(r)}
	if needAuth {
		present, valid := attachUser(c)
		if !valid {
			if present {
				writeTokenInvalid(w)
			} else {
				writeUnauthorized(w)
			}
			return
		}
	}
	if err := h(c); err != nil {
		writeJSON(w, http.StatusOK, apiResponse{Code: -1, Message: err.Error()})
	}
}

// writeTokenInvalid 对应原版“带了无效/过期 JWT”的响应：HTTP 200 + {"code":401,"result":null}。
func writeTokenInvalid(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", "26")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"code":401,"result":null}`))
}

// serveStatic 复刻原版前端静态资源路由（130 逐项实测，2026-12-23）：
//   - 受 basic 认证保护的是「根路径与 4 个顶层文件」：/、/index.html、/favicon.ico、/logo.png、/app.config.js；
//     匹配时对路径做首尾 '/' 裁剪（//index.html、/index.html/ 等同样先要求 401，认证后因非规范路径返回空 404）；
//     非 GET（HEAD/POST/PUT/OPTIONS 等）在受保护路径上也先过 basic 认证，再落到 2001 字节 beego 404 页；
//   - GET /（含 /// 等纯斜杠路径）经认证后 302 → /index.html（http.Redirect 标准 34 字节 HTML body）；
//   - GET 其它路径：命中嵌入前端文件即 200（Cache-Control: max-age=2592000、Last-Modified=当前本地时间按
//     http.TimeFormat 输出、Content-Type 按扩展名固定映射、忽略 Range、支持 If-Modified-Since→304）；
//     /assets/* 与 /resource/* 不要求 basic 认证；不存在返回空 body 404（Content-Length: 0）；
//   - 非 GET 的其它路径：返回 beego 默认 404 HTML 页（2001 字节）。
func (a *app) serveStatic(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	trimmed := strings.Trim(p, "/")
	protected := trimmed == "" || trimmed == "index.html" || trimmed == "favicon.ico" ||
		trimmed == "logo.png" || trimmed == "app.config.js"
	if protected && appCfg != nil && appCfg.WebBasicAuth {
		if !checkWebBasicAuth(r) {
			writeBasicAuth401(w)
			return
		}
	}
	if r.Method != http.MethodGet {
		writeBeego404(w)
		return
	}
	if trimmed == "" {
		http.Redirect(w, r, "/index.html", http.StatusFound)
		return
	}
	name := strings.TrimPrefix(p, "/")
	data, err := fs.ReadFile(a.web, name)
	if err != nil {
		writeEmpty404(w)
		return
	}
	// 原版 /app.config.js 在嵌入模板基础上把 VITE_GLOB_APP_TITLE 的空串替换为配置 web_title
	// （原样插入，不做 JSON 转义；130 实测 web_title='A"B\C<script>&' 也直接写入）。
	if name == "app.config.js" && appCfg != nil {
		data = []byte(strings.Replace(string(data), `"VITE_GLOB_APP_TITLE":""`,
			`"VITE_GLOB_APP_TITLE":"`+appCfg.WebTitle+`"`, 1))
	}
	modtime := time.Now().Truncate(time.Second)
	if ims := r.Header.Get("If-Modified-Since"); ims != "" {
		if t, perr := http.ParseTime(ims); perr == nil && !modtime.After(t) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	if strings.HasSuffix(name, ".html") || strings.HasSuffix(name, ".js") {
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	} else {
		w.Header().Set("Cache-Control", "max-age=2592000")
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Content-Type", staticContentType(name))
	w.Header().Set("Last-Modified", modtime.Format(http.TimeFormat))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// checkWebBasicAuth 复刻原版 HTTP Basic 校验（130 实测）：
// 头必须以大小写敏感的 "Basic " 开头（小写/大写均 401）；base64 用标准字母表且必须带正确填充；
// 解码结果按第一个 ':' 切分用户名与密码，与配置 web_username/web_password 比较。
func checkWebBasicAuth(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	const prefix = "Basic "
	if !strings.HasPrefix(h, prefix) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(h[len(prefix):])
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok || appCfg == nil {
		return false
	}
	uOK := subtle.ConstantTimeCompare([]byte(user), []byte(appCfg.WebUsername)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(pass), []byte(appCfg.WebPassword)) == 1
	return uOK && pOK
}

func writeBasicAuth401(w http.ResponseWriter) {
	w.Header().Set("Www-Authenticate", `Basic realm="Authorization Required"`)
	w.Header().Set("Content-Length", "17")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte("401 Unauthorized\n"))
}

func writeEmpty404(w http.ResponseWriter) {
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusNotFound)
}

func writeBeego404(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(beego404HTML)))
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write(beego404HTML)
}

// staticContentType 是原版静态响应的扩展名→Content-Type 固定表（130 实测全部 8 种前端扩展名）。
func staticContentType(name string) string {
	ext := ""
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		ext = strings.ToLower(name[i:])
	}
	switch ext {
	case ".html":
		return "text/html; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".js":
		return "application/javascript"
	case ".ico":
		return "image/x-icon"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".svg":
		return "image/svg+xml"
	case ".woff":
		return "font/woff"
	}
	return "application/octet-stream"
}

// writeUnauthorized 对应原版未认证响应（130 实测：HTTP 401、空 body、Connection: close）。
func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("Content-Length", "0")
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusUnauthorized)
}
