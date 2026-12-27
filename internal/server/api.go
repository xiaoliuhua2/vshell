package server

import (
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
)

// HandlerFunc 是重建的 controller 方法签名。
// 原程序为 beego v1 controller；这里用最小的自定义 Ctx 等价实现。
type HandlerFunc func(*Ctx) error

// Ctx 包装一次请求；params 合并了 query / JSON body / form。
type Ctx struct {
	W      http.ResponseWriter
	R      *http.Request
	params map[string]any
	q      map[string]any // 仅 query + form（不读 JSON body），对应原版 Input().Query 风格 handler（下载类）
	User   *User
}

// apiResponse 是前端 axios 拦截器约定的响应结构：
// {code: 0 成功, -1 错误, 401 超时, result: ..., message: ...}（见 frontend/assets/vr0UQxwYG.js 340k 附近）。
type apiResponse struct {
	Code    int    `json:"code"`
	Message string `json:"message,omitempty"`
	Result  any    `json:"result,omitempty"`
	Type    string `json:"type,omitempty"`
}

// apiError 是原版 JsonErr 的包络：始终带 "result":null 与 "type":"error"。
type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Result  any    `json:"result"`
	Type    string `json:"type"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte(`{"code":-1,"message":"marshal error","result":null,"type":"error"}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// OK 对应原程序的 JsonOkResult：{"code":0,"message":"ok","result":...,"type":"success"}。
func (c *Ctx) OK(result any) {
	writeJSON(c.W, http.StatusOK, apiResponse{Code: 0, Message: "ok", Result: result, Type: "success"})
}

// OKMessage 对应 JsonOkMessage：{"code":0,"message":msg,"type":"success"}（无 result 字段）。
func (c *Ctx) OKMessage(msg string) {
	writeJSON(c.W, http.StatusOK, apiResponse{Code: 0, Message: msg, Type: "success"})
}

// Err 对应 JsonErr：{"code":-1,"message":...,"result":null,"type":"error"}（HTTP 仍 200）。
func (c *Ctx) Err(msg string) {
	writeJSON(c.W, http.StatusOK, apiError{Code: -1, Message: msg, Result: nil, Type: "error"})
}

// Timeout 对应 JsonTimeout：401。
func (c *Ctx) Timeout() {
	writeJSON(c.W, http.StatusOK, apiResponse{Code: 401, Message: "timeout", Type: "error"})
}

// notImplemented 是未实现 handler 的占位：HTTP 501 + code=-1，提示对应的原方法。
func notImplemented(name string) HandlerFunc {
	return func(c *Ctx) error {
		msg := "not implemented: " + name
		writeJSON(c.W, http.StatusNotImplemented, apiResponse{Code: -1, Message: msg})
		return nil
	}
}

// parseParams 解析请求参数（query + JSON body + form）。
// 前端 vben 的请求封装对 POST 用 params，axios 默认可能放 query 或 body，这里全部兼容。
func parseParams(r *http.Request) map[string]any {
	out := map[string]any{}
	for k, vals := range r.URL.Query() {
		if len(vals) > 0 {
			out[k] = vals[0]
		}
	}
	if r.Body != nil {
		ct := r.Header.Get("Content-Type")
		mt, _, _ := mime.ParseMediaType(ct)
		switch {
		case mt == "application/json" || strings.HasPrefix(ct, "application/json"):
			body, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
			if len(body) > 0 {
				var m map[string]any
				if err := json.Unmarshal(body, &m); err == nil {
					for k, v := range m {
						out[k] = v
					}
				}
			}
		case mt == "application/x-www-form-urlencoded" || mt == "multipart/form-data":
			// 不调用 ParseMultipartForm，避免 upload handler 需要自己读 body；
			// 由 handler 按需调用 r.ParseForm。
			_ = r.ParseForm()
			for k, vals := range r.PostForm {
				if len(vals) > 0 {
					out[k] = vals[0]
				}
			}
		}
	}
	return out
}

// parseQueryOnly 解析 query + urlencoded/multipart form 参数（不含 JSON body）。
// 原版下载类 handler 用 query/form 读取参数，POST JSON body 会被忽略（Kali 实测）。
func parseQueryOnly(r *http.Request) map[string]any {
	out := map[string]any{}
	for k, vals := range r.URL.Query() {
		if len(vals) > 0 {
			out[k] = vals[0]
		}
	}
	ct := r.Header.Get("Content-Type")
	mt, _, _ := mime.ParseMediaType(ct)
	if mt == "application/x-www-form-urlencoded" || mt == "multipart/form-data" {
		_ = r.ParseForm()
		for k, vals := range r.PostForm {
			if len(vals) > 0 {
				out[k] = vals[0]
			}
		}
	}
	return out
}

func asString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case json.Number:
		return x.String()
	default:
		return fmt.Sprint(x)
	}
}

func asInt(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case float64:
		return int(x)
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func asBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case string:
		b, _ := strconv.ParseBool(strings.TrimSpace(x))
		return b
	default:
		return false
	}
}

// Str/Int/Bool/Has 对应原程序 ApiBaseController.JsonGetStr/JsonGetInt/JsonGetBool 等。
func (c *Ctx) Str(key string) string { return asString(c.params[key]) }
func (c *Ctx) Int(key string) int    { return asInt(c.params[key]) }
func (c *Ctx) Bool(key string) bool  { return asBool(c.params[key]) }
func (c *Ctx) Has(key string) bool {
	_, ok := c.params[key]
	return ok
}

// Q* 对应只读 query/form 的原版参数读取（下载接口）。
func (c *Ctx) QStr(key string) string {
	if c.q == nil {
		return ""
	}
	return asString(c.q[key])
}
func (c *Ctx) QInt(key string) int {
	if c.q == nil {
		return 0
	}
	return asInt(c.q[key])
}
func (c *Ctx) QBool(key string) bool {
	if c.q == nil {
		return false
	}
	return asBool(c.q[key])
}
