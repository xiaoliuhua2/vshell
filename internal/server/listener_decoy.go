package server

// 本文件还原 Listener HTTP 连接处理 0x16289e0 里非下载分支的两类固定响应（130 抓包逐字节）：
//
//  1. 探针诱饵（GET 非 ?/s 路径、POST 任意路径，且不是合法 WebSocket 握手）：
//     HTTP/1.1 200 OK + text/html + 637 字节 nginx 默认欢迎页（原版 0x111d360 "Upgrade" 失败时写出），
//     写完即关闭连接。
//  2. Sec-WebSocket-Version 存在但不等于 "13" 时的 426：
//     "handshake error: bad \"Sec-WebSocket-Version\" header"（Content-Length 51）。

const listenerDecoyNginxResp = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 637\r\n\r\n" +
	"<!DOCTYPE html>\r\n" +
	"<html>\r\n" +
	"<head>\r\n" +
	"<title>Welcome to nginx!</title>\r\n" +
	"<style>\r\n" +
	"    body {\r\n" +
	"        width: 35em;\r\n" +
	"        margin: 0 auto;\r\n" +
	"        font-family: Tahoma, Verdana, Arial, sans-serif;\r\n" +
	"    }\r\n" +
	"</style>\r\n" +
	"</head>\r\n" +
	"<body>\r\n" +
	"<h1>Welcome to nginx!</h1>\r\n" +
	"<p>If you see this page, the nginx web server is successfully installed and\r\n" +
	"working. Further configuration is required.</p>\r\n" +
	"\r\n" +
	"<p>For online documentation and support please refer to\r\n" +
	"<a href=\"http://nginx.org/\">nginx.org</a>.<br/>\r\n" +
	"Commercial support is available at\r\n" +
	"<a href=\"http://nginx.com/\">nginx.com</a>.</p>\r\n" +
	"\r\n" +
	"<p><em>Thank you for using nginx.</em></p>\r\n" +
	"</body>\r\n" +
	"</html>\r\n"

const listenerWSVersionErrResp = "HTTP/1.1 426 Upgrade Required\r\nContent-Type: text/html; charset=utf-8\r\nSec-WebSocket-Version: 13\r\nContent-Length: 51\r\n\r\nhandshake error: bad \"Sec-WebSocket-Version\" header"
