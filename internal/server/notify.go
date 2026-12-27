package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"time"
)

// notifyNewClientOnline 在新客户端首次 conf 注册成功时，异步向配置的钉钉/企业微信机器人发送上线通知。
// 默认未配置 webhook 时不发任何网络请求，也不影响注册主流程。
func notifyNewClientOnline(cl *Client) {
	if cl == nil || appCfg == nil {
		return
	}
	msg := "客户端上线通知\n"
	if appCfg.DingdingKeyWord != "" {
		msg = appCfg.DingdingKeyWord + "\n" + msg
	}
	msg += "ID: " + itoa(cl.Id) + "  主机: " + cl.HostName + "  用户: " + cl.UserName +
		"  系统: " + cl.OsName + "  来源IP: " + cl.Addr + "  本地IP: " + cl.LocalIP + "  协议: " + cl.Tp

	cli := &http.Client{Timeout: 5 * time.Second}
	if appCfg.DingdingAccessToken != "" {
		body, _ := json.Marshal(map[string]any{
			"msgtype": "text",
			"text":    map[string]string{"content": msg},
		})
		req, err := http.NewRequest(http.MethodPost,
			"https://oapi.dingtalk.com/robot/send?access_token="+appCfg.DingdingAccessToken,
			bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			if resp, derr := cli.Do(req); derr == nil {
				_ = resp.Body.Close()
			}
		}
	}
	if appCfg.WxKey != "" {
		body, _ := json.Marshal(map[string]any{
			"msgtype": "text",
			"text":    map[string]string{"content": msg},
		})
		req, err := http.NewRequest(http.MethodPost,
			"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key="+appCfg.WxKey,
			bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			if resp, derr := cli.Do(req); derr == nil {
				_ = resp.Body.Close()
			}
		}
	}
}

func itoa(n int) string {
	return strconv.Itoa(n)
}
