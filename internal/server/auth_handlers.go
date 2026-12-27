package server

import (
	"encoding/json"
	"time"
)

// 已按伪代码还原的认证接口：
//   - 静态/rea_server/handlers_all/0x1834020.c  LoginController.Login
//   - 静态/rea_server/handlers_all/0x18345a0.c  LoginController.Logout
//   - 静态/rea_server/handlers_all/0x1834600.c  LoginController.GetUserInfo
//
// Login 逻辑（伪代码 + unicorn 解出的串）：
//   读取 username / password；分别与配置 web_username / web_password 做常量时间比较；
//   成功签发 token，响应 {"username","token","realName","desc":"manager"} 的对象；
//   失败 JsonErr("Incorrect account or password！")（全角感叹号）；签发失败 JsonErr("Error")。

func init() {
	register("LoginController", "Login", handleLogin)
	register("LoginController", "Logout", handleLogout)
	register("LoginController", "GetUserInfo", handleGetUserInfo)
}

func handleLogin(c *Ctx) error {
	username := c.Str("username")
	password := c.Str("password")
	if !constantTimeEqual(password, appCfg.WebPassword) || !constantTimeEqual(username, appCfg.WebUsername) {
		c.Err("Incorrect account or password！")
		return nil
	}
	tok, err := signToken(username, 7*24*time.Hour)
	if err != nil {
		c.Err("Error")
		return nil
	}
	c.OK(map[string]any{
		"username": username,
		"token":    tok,
		"realName": username,
		"desc":     "manager",
		"userId":   "1",
		"roles":    []roleItem{{RoleName: "Super Admin", Value: "super"}},
	})
	return nil
}

func handleLogout(c *Ctx) error {
	// 原版 130：{"code":0,"message":"Token has been destroyed","type":"success"}（token 无状态，直接回该文案）。
	c.OKMessage("Token has been destroyed")
	return nil
}

type roleItem struct {
	RoleName string `json:"roleName"`
	Value    string `json:"value"`
}

func handleGetUserInfo(c *Ctx) error {
	if c.User == nil {
		c.Timeout()
		return nil
	}
	username := c.User.UserName
	// Kali 实测：result.token 原样返回请求的 Authorization 头（Basic 时是 "Basic base64"；无该头时为空串），
	// 不是 JWT 本身。
	tokHdr := c.R.Header.Get("Authorization")
	c.OK(map[string]any{
		"userId":   "1",
		"username": username,
		"realName": username,
		"avatar":   "",
		"desc":     "manager",
		"token":    tokHdr,
		"homePath": "/dashboard/index",
		"roles":    []roleItem{{RoleName: "Super Admin", Value: "super"}},
	})
	return nil
}

// /getPermCode：前端 changePermissionCode 直接 setPermCodeList(返回值)，要求字符串数组。
func handlePermCode(c *Ctx) error {
	c.OK([]string{"manager"})
	return nil
}

// /getMenuList：前端按 vben 的后端路由格式解析（path/name/component/meta/children）。
// 由 11_gen_menu.py 从打包 JS 的 14 个路由模块提取（component 字符串均命中前端视图表）。
func handleMenuList(c *Ctx) error {
	var menus []any
	if err := json.Unmarshal(menuGenJSON, &menus); err != nil {
		c.Err(err.Error())
		return nil
	}
	c.OK(menus)
	return nil
}
