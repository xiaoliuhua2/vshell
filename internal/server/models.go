package server

import "sync"

// 本文件的数据结构来自 unstrip 2.2.0 从 RTTI 恢复的字段布局
// （静态/unstrip/types_go.txt，izD2zQBT10.* 与 CyyCMZvW.User），
// 字段名、顺序、偏移与原程序一致；原程序内嵌的随机命名 sync 锁改为 mu。

// User 对应 CyyCMZvW.User（JWT claims，json tag 为原样）。
type User struct {
	TokenType string `json:"token_type"`
	JTI       string `json:"jti"`
	USERID    string `json:"user_id"`
	ROLEID    string `json:"role_id"`
	UserName  string `json:"username"`
}

// Flow 对应 izD2zQBT10.Flow。
type Flow struct {
	ExportFlow int64
	InletFlow  int64
	FlowLimit  int64
	mu         sync.Mutex `json:"-"`
}

// Health 对应 izD2zQBT10.Health（嵌入 Host/Tunnel）。
type Health struct {
	HealthCheckTimeout  int
	HealthMaxFail       int
	HealthCheckInterval int
	HealthNextTime      int64
	HealthMap           map[string]int
	HttpHealthUrl       string
	HealthRemoveArr     []string
	HealthCheckType     string
	HealthCheckTarget   string
	mu                  sync.Mutex `json:"-"`
}

// Target 对应 izD2zQBT10.Target。
type Target struct {
	nowIndex   int
	TargetStr  string
	TargetArr  []string
	LocalProxy bool
	mu         sync.Mutex `json:"-"`
}

// MultiAccount 对应 izD2zQBT10.MultiAccount。
type MultiAccount struct {
	AccountMap map[string]string
}

// Pair 对应 izD2zQBT10.Pair（内部排序/绑定结构）。
type Pair struct {
	key        string
	cId        int
	order      string
	clientFlow *Flow
}

// ClientRate 对应原版 wF_ZZX0f.Z0p8zizKt：单字段结构体，无 json tag，字段名原样作为 JSON 键
// （Kali 实测 Client 序列化为 "Rate":{"SyTK24dhQY2":0}）。
type ClientRate struct {
	SyTK24dhQY2 int64
}

// Client 对应 izD2zQBT10.Client（264 B）。
type Client struct {
	Id            int
	IsConnect     bool
	VerifyKey     string
	Tp            string
	Addr          string
	Remark        string
	Status        bool
	LocalIP       string
	UserName      string
	HostName      string
	Location      string
	OsName        string
	ProcessName   string
	PingCheckTime int
	RateLimit     int
	Flow          *Flow
	Rate          *ClientRate // 原类型 wF_ZZX0f.Z0p8zizKt（单字段结构，见上）
	NoStore       bool
	NoDisplay     bool
	MaxConn       int
	NowConn       int32
	mu            sync.Mutex `json:"-"`
}

// Listener 对应 izD2zQBT10.Listener（192 B）。
type Listener struct {
	Id                int
	ListenAddr        string
	ConnectAddr       string
	Remark            string
	Status            bool
	Mode              string
	Vkey              string
	EncryptSalt       string
	DisconnectTimeout int
	PingInterval      int
	DNSDomain         string
	PublicDNS         string
	MaxDNSsize        int
	OssUrl            string
	NoStore           bool
}

// Tunnel 对应 izD2zQBT10.Tunnel（384 B）。
type Tunnel struct {
	Id           int
	Port         int
	ServerIp     string
	Mode         string
	Status       bool
	RunStatus    bool
	Client       *Client
	Ports        string
	Flow         *Flow
	Username     string
	Password     string
	Remark       string
	TargetAddr   string
	NoStore      bool
	LocalPath    string
	StripPre     string
	Target       *Target
	MultiAccount *MultiAccount
	Health       Health     `json:"-"`
	mu           sync.Mutex `json:"-"`
}

// Host 对应 izD2zQBT10.Host（344 B），HTTP 反向代理/主机映射。
type Host struct {
	Id           int
	Host         string
	HeaderChange string
	HostChange   string
	Location     string
	Remark       string
	Scheme       string
	CertFilePath string
	KeyFilePath  string
	NoStore      bool
	IsClose      bool
	Flow         *Flow
	Client       *Client
	Target       *Target
	Health       Health     `json:"-"`
	mu           sync.Mutex `json:"-"`
}
