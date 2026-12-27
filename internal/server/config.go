package server

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// Config 对应原始 conf/setting.conf 的键值（见 参考包 refs/vshell_4.9.3/v_linux_amd64/conf/setting.conf）。
type Config struct {
	WebUsername         string
	WebPassword         string
	WebJWTSecret        string
	WebTitle            string
	WebPort             string
	WebIP               string
	MasterType          string
	DingdingAccessToken string
	DingdingKeyWord     string
	WxKey               string
	WebBasicAuth        bool
	// WebOpenSSL 对应 setting.conf 的 web_open_ssl：原版仅严格等于小写 "true" 时启用 TLS
	// （"1"/"yes"/"True"/"TRUE" 等均按 HTTP 启动，130 实测）。
	WebOpenSSL bool
	// WebCertFile / WebKeyFile 对应 web_cert_file / web_key_file：原版默认空串；
	// 相对路径按进程当前工作目录解析（130 实测）。
	WebCertFile string
	WebKeyFile  string
	// LogLevel / LogPath 对应 setting.conf 的 log_level / log_path（原版默认 3 / ""，Dashboard 回显）。
	LogLevel string
	LogPath  string
	// ClientLimit 为 lic 上限（0=不限）。原版从配置 Int(...) 读取（handle_full.txt 0x163c740），
	// 键名未还原；重建版用 client_limit 键。
	ClientLimit int
	// VIP 对应原版 config.Bool("vip")（stageless/dll 的 oss 分支与 oss 相关接口的门槛）。
	// 原版由授权文件在启动时置位；重建版默认 true（等价已授权），可用配置 vip=false 关闭。
	VIP bool
	// P2PIP / P2PPort 对应 setting.conf 的 p2p_ip / p2p_port：p2pm 命令下发给 agent 的
	// P2P 地址（原版 config.String("p2p_ip") / sub_1639460()="p2p_port"，默认空）。
	P2PIP   string
	P2PPort string
	// IPLimit 对应 config "ip_limit"（值为 "1"/"true" 时启用：SendLinkInfo 校验链接 RemoteAddr 的 IP
	// 必须在 rgst 登记的未过期列表内）。
	IPLimit bool
}

func defaultConfig() *Config {
	return &Config{
		WebUsername: "admin",
		WebPassword: "qwe123qwe",
		WebTitle:    "管理平台",
		WebPort:     "8082",
		WebIP:       "0.0.0.0",
		MasterType:  "web",
		LogLevel:    "3",
		VIP:         true,
	}
}

// loadConfig 解析 setting.conf；文件不存在时返回默认值（与参考包默认一致：admin/qwe123qwe）。
func loadConfig(path string) *Config {
	cfg := defaultConfig()
	if path == "" {
		return cfg
	}
	f, err := os.Open(path)
	if err != nil {
		return cfg
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "web_username":
			cfg.WebUsername = v
		case "web_password":
			cfg.WebPassword = v
		case "web_jwt_secret":
			cfg.WebJWTSecret = v
		case "web_title":
			cfg.WebTitle = v
		case "web_port":
			cfg.WebPort = v
		case "web_ip":
			cfg.WebIP = v
		case "master_type":
			cfg.MasterType = v
		case "dingding_access_token":
			cfg.DingdingAccessToken = v
		case "dingding_key_word":
			cfg.DingdingKeyWord = v
		case "wx_key":
			cfg.WxKey = v
		case "web_basic_auth":
			// 原版按 spf13/cast 风格解析：true/1/yes/y/on/t 为真（忽略大小写与首尾空白），
			// 其它（false/0/no/n/off/f/无效值）为假（130 实测）。
			cfg.WebBasicAuth = parseCastBool(v)
		case "web_open_ssl":
			cfg.WebOpenSSL = v == "true"
		case "web_cert_file":
			cfg.WebCertFile = v
		case "web_key_file":
			cfg.WebKeyFile = v
		case "log_level":
			cfg.LogLevel = v
		case "log_path":
			cfg.LogPath = v
		case "client_limit":
			n, _ := strconv.Atoi(v)
			cfg.ClientLimit = n
		case "vip":
			if b, err := strconv.ParseBool(v); err == nil {
				cfg.VIP = b
			}
		case "p2p_ip":
			cfg.P2PIP = v
		case "p2p_port":
			cfg.P2PPort = v
		case "ip_limit":
			cfg.IPLimit = v == "1" || strings.EqualFold(v, "true")
		}
	}
	return cfg
}

// parseCastBool 对应原版 web_basic_auth 的布尔解析（130 实测取值矩阵与 cast.ToBoolE 一致）：
// true/1/yes/y/on/t → true；false/0/no/n/off/f 及无效值 → false。
func parseCastBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "t", "true", "yes", "y", "on":
		return true
	}
	return false
}

// setSetting 对应 SettingController.Edit 对 beego config.Set 的调用（内存生效）。
func (c *Config) setSetting(key, value string) {
	switch key {
	case "dingding_access_token":
		c.DingdingAccessToken = value
	case "dingding_key_word":
		c.DingdingKeyWord = value
	case "wx_key":
		c.WxKey = value
	}
}
