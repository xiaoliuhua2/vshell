package server

import "net"

// wrapConnRawLog 保留原函数签名用于兼容调用点；移除测试环境变量抓包回传钩子，原样透传连接。
func wrapConnRawLog(conn net.Conn) net.Conn { return conn }
