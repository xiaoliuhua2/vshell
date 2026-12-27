// Package resources 内嵌 Web 前端、菜单数据、404 页面及协议查表/插件 loader 模板。
package resources

import "embed"

// Web 前端面板（原版 221 个文件）。
//
//go:embed all:web
var WebFiles embed.FS

// MenuGenJSON 是 /getMenuList 的返回值。
//
//go:embed menu_gen.json
var MenuGenJSON []byte

// Beego404HTML 是原版未匹配路由（非 GET/非静态路径）时的固定 404 页面（2001 字节）。
//
//go:embed beego_404.html
var Beego404HTML []byte

// GBKTable 是 GBK→UTF-8 映射表。
//
//go:embed gbk_table.bin
var GBKTable []byte

// PluginLoaderAMD64 / PluginLoader386 是 Windows 插件 Donut 载荷的 loader 模板。
//
//go:embed plugin_loader_amd64.bin
var PluginLoaderAMD64 []byte

//go:embed plugin_loader_386.bin
var PluginLoader386 []byte
