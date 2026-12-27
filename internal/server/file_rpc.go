package server

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
)

// FileController 的对外 RPC（chan/file 命令的 mux 会话之上）：
// 原版以 mrQbkP 多路复用会话开流，发送 JSON 请求：
//   {"ConnType":"v","Host":"v","LocalProxy":false,"RemoteAddr":"v",
//    "Req":{"Pass":"v","Type":"<op>","File":null,"Z1":"","Z2":"","Z3":"","Z4":"","Z5":""},
//    "Option":{"Timeout":5000000000}}
// 流内消息 = [u32 LE 长度][正文]；响应正文一般是 "->|<内容>|<-"（错误为 "->|ERROR://<msg>|<-"），
// Download 例外（裸数据 / "<--end"）。
// 依据：130 原版 MITM 抓包（静态/oracle_mux/）+ 伪代码 0x182b6e0 等。

type fileReqInner struct {
	Pass string `json:"Pass"`
	Type string `json:"Type"`
	File any    `json:"File"`
	Z1   string `json:"Z1"`
	Z2   string `json:"Z2"`
	Z3   string `json:"Z3"`
	Z4   string `json:"Z4"`
	Z5   string `json:"Z5"`
}

type fileReqOption struct {
	Timeout int64 `json:"Timeout"`
}

type fileReqEnvelope struct {
	ConnType   string        `json:"ConnType"`
	Host       string        `json:"Host"`
	LocalProxy bool          `json:"LocalProxy"`
	RemoteAddr string        `json:"RemoteAddr"`
	Req        fileReqInner  `json:"Req"`
	Option     fileReqOption `json:"Option"`
}

const (
	fileRPCTimeoutNs = 5000000000
	fileRPCFileMax   = 64 << 20
)

var (
	errFileIDNull = errors.New("id error")
)

// fileRPC 开流发送请求并读回原始正文（未去 ->| 包装，用于 Download）。
func fileRPC(id int, op string, fileVal any, z1, z2, z3, z4, z5 string) ([]byte, error) {
	sess, err := lookupClientMux(id)
	if err != nil {
		return nil, err
	}
	st, err := sess.openStream()
	if err != nil {
		return nil, err
	}
	defer st.closeStream()

	msg := fileReqEnvelope{
		ConnType:   "v",
		Host:       "v",
		LocalProxy: false,
		RemoteAddr: "v",
		Req: fileReqInner{
			Pass: "v",
			Type: op,
			File: fileVal,
			Z1:   z1,
			Z2:   z2,
			Z3:   z3,
			Z4:   z4,
			Z5:   z5,
		},
		Option: fileReqOption{Timeout: fileRPCTimeoutNs},
	}
	raw, err := json.Marshal(&msg)
	if err != nil {
		return nil, err
	}
	if len(raw) > fileRPCFileMax {
		return nil, errors.New("request too large")
	}
	if err := st.writeMessage(raw); err != nil {
		return nil, err
	}
	body, err := st.readMessage()
	if err != nil {
		return nil, err
	}
	return body, nil
}

// fileRPCText 发送请求并按原版规则解析 ->|...|<- 正文：ERROR:// 前缀转 error。
func fileRPCText(id int, op string, fileVal any, z1, z2, z3, z4, z5 string) (string, error) {
	if id == 0 {
		return "", errFileIDNull
	}
	raw, err := fileRPC(id, op, fileVal, z1, z2, z3, z4, z5)
	if err != nil {
		return "", err
	}
	s := string(raw)
	s = strings.TrimPrefix(s, "->|")
	s = strings.TrimSuffix(s, "|<-")
	if strings.HasPrefix(s, "ERROR://") {
		return "", errors.New(strings.TrimPrefix(s, "ERROR://"))
	}
	return s, nil
}

// 确认 4B 小端消息长度解析辅助（供调试/测试）。
var _ = binary.LittleEndian
