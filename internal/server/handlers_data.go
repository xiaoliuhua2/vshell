package server

import (
	"fmt"
	"log"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
)

// 这一批 handler 按 Kuna 伪代码 + unicorn 解出的原文字符串做实现：
//   DashboardController.Info
//   SettingController.Get / Edit
//   ClientController.List / Get / EditRemark / DelList
//   ListenerController.List / Add / Edit / EditRemark / Del / DelList / Start / Stop
//   TunnelController.List / EditRemark / Del / DelList
// Start/Stop 会真正拉起/关闭监听端口（listener_runtime.go）；Tunnel 的 Start/Stop 尚未还原。

func init() {
	register("DashboardController", "Info", handleDashboardInfo)
	register("SettingController", "Get", handleSettingGet)
	register("SettingController", "Edit", handleSettingEdit)

	register("ClientController", "List", handleClientList)
	register("ClientController", "Get", handleClientGet)
	register("ClientController", "EditRemark", handleClientEditRemark)
	register("ClientController", "DelList", handleClientDelList)

	register("ListenerController", "List", handleListenerList)
	register("ListenerController", "Add", handleListenerAdd)
	register("ListenerController", "Edit", handleListenerEdit)
	register("ListenerController", "EditRemark", handleListenerEditRemark)
	register("ListenerController", "Del", handleListenerDel)
	register("ListenerController", "DelList", handleListenerDelList)
	register("ListenerController", "Start", handleListenerStart)
	register("ListenerController", "Stop", handleListenerStop)

	register("TunnelController", "List", handleTunnelList)
	register("TunnelController", "Add", handleTunnelAdd)
	register("TunnelController", "Edit", handleTunnelEdit)
	register("TunnelController", "EditRemark", handleTunnelEditRemark)
	register("TunnelController", "Del", handleTunnelDel)
	register("TunnelController", "DelList", handleTunnelDelList)
	register("TunnelController", "Start", handleTunnelStart)
	register("TunnelController", "Stop", handleTunnelStop)

	register("DownloadController", "Stage", handleDownloadStage)
	register("DownloadController", "Stageless", handleDownloadStageless)
	register("DownloadController", "Dll", handleDownloadDll)
	register("DownloadController", "Listen", handleDownloadListen)
	register("DownloadController", "ListenDll", handleDownloadListenDll)
	register("DownloadController", "Shellcode", handleDownloadShellcode)
}

// ---------- Dashboard ----------

// Dashboard.Info（0x18232e0.c + Kali/130 原版实测）：
// 字段名/类型与前端 vCJcyM8qs.js 默认对象一致；动态指标（cpu/disk/mem/load/tcp/io）来自系统采样，
// 其余（clientNum/licTime/version 等）为授权与编译常量。
func handleDashboardInfo(c *Ctx) error {
	appStore.mu.RLock()
	clientCount, clientOnline := len(appStore.Clients), 0
	for _, x := range appStore.Clients {
		if x.IsConnect {
			clientOnline++
		}
	}
	listenerCount, listenerOnline := len(appStore.Listeners), 0
	for _, x := range appStore.Listeners {
		if x.Status {
			listenerOnline++
		}
	}
	hostCount := len(appStore.Hosts)
	tunnelCounts := map[string]int{}
	for _, t := range appStore.Tunnels {
		if t != nil {
			tunnelCounts[t.Mode]++
		}
	}
	appStore.mu.RUnlock()

	ipLimit := ""
	if appCfg.IPLimit {
		ipLimit = "1"
	}
	m := map[string]any{
		"clientCount":         clientCount,
		"clientNum":           "99",
		"clientOnlineCount":   clientOnline,
		"exportFlowCount":     atomic.LoadInt64(&globalExportFlow),
		"flowStoreInterval":   "",
		"hostCount":           hostCount,
		"httpProxyCount":      0, // Kali 实测：新增 Mode=http 隧道后该字段仍为 0
		"httpProxyPort":       "",
		"httpsProxyPort":      "",
		"icmp":                0,
		"icmpmsg":             0,
		"inletFlowCount":      atomic.LoadInt64(&globalInletFlow),
		"ip":                  0,
		"ipLimit":             ipLimit,
		"licTime":             "20991201",
		"listenerCount":       listenerCount,
		"listenerOnlineCount": listenerOnline,
		"logLevel":            appCfg.LogLevel,
		"logPath":             appCfg.LogPath,
		"p2pCount":            tunnelCounts["p2p"],
		"p2pPort":             appCfg.P2PPort,
		"secretCount":         tunnelCounts["secret"],
		"socks5Count":         tunnelCounts["socks5"],
		"tcpC":                0,
		"tcpCount":            0,
		"udp":                 0,
		"udpCount":            0,
		"udplite":             0,
		"version":             "4.9.3",
		"vip":                 appCfg.VIP,
		"web_basic_auth":      appCfg.WebBasicAuth,
		"web_port":            appCfg.WebPort,
	}
	for k, v := range sysDashboardMetrics() {
		m[k] = v
	}
	c.OK(m)
	return nil
}

// ---------- Setting ----------

// Setting.Get（0x1837240.c）：返回 map[string]interface{}，三个键
// dingding_access_token / dingding_key_word / wx_key（unicorn 解出的原串）。
func handleSettingGet(c *Ctx) error {
	c.OK(map[string]any{
		"dingding_access_token": appCfg.DingdingAccessToken,
		"dingding_key_word":     appCfg.DingdingKeyWord,
		"wx_key":                appCfg.WxKey,
	})
	return nil
}

// Setting.Edit（0x18374a0.c）：对三个键逐个 JsonGetStr，非空则 config.Set，最后 JsonOkMessage("modified success")。
func handleSettingEdit(c *Ctx) error {
	for _, k := range []string{"dingding_access_token", "dingding_key_word", "wx_key"} {
		if v := c.Str(k); v != "" {
			appCfg.setSetting(k, v)
		}
	}
	c.OKMessage("modified success")
	return nil
}

// ---------- Client ----------

func pageArgs(c *Ctx) (int, int) {
	page := c.Int("page")
	if page <= 0 {
		page = 1
	}
	ps := c.Int("pageSize")
	if ps <= 0 {
		ps = 9999
	}
	return page, ps
}

// Client.List（0x1820e00.c）：参数 page/pageSize/status/field/order/search/sort；
// 返回 map：total/items（外加 Port/DnsPort）。
func handleClientList(c *Ctx) error {
	page, ps := pageArgs(c)
	field, order, search := c.Str("field"), c.Str("order"), c.Str("search")
	appStore.mu.RLock()
	all := make([]*Client, 0, len(appStore.Clients))
	for _, cl := range appStore.Clients {
		all = append(all, cl)
	}
	appStore.mu.RUnlock()

	// 130 实测：clientCount=全部客户端数（含 NoDisplay 隐藏项）；clientOnlineCount=全部在线数；
	// total/items 只针对 NoDisplay==false 的可见项；total 只受 search 影响（不受 status/分页影响）；
	// status（若给出）按 IsConnect 过滤 items。
	online := 0
	visible := make([]*Client, 0, len(all))
	kw := strings.ToLower(search)
	for _, cl := range all {
		if cl.IsConnect {
			online++
		}
		if cl.NoDisplay {
			continue
		}
		if kw != "" && !strings.Contains(strings.ToLower(cl.Addr+cl.Remark+cl.LocalIP+cl.HostName+cl.ProcessName+cl.OsName+cl.UserName+cl.Tp), kw) {
			continue
		}
		visible = append(visible, cl)
	}
	total := len(visible)
	sortClients(visible, field, order)
	filtered := visible
	// Kali 实测：仅 status 为真时过滤在线；status=false/0/缺省 一律返回全部（不筛离线）。
	if c.Bool("status") {
		filtered = make([]*Client, 0, len(visible))
		for _, cl := range visible {
			if cl.IsConnect {
				filtered = append(filtered, cl)
			}
		}
	}
	items := pageSlice(filtered, page, ps)
	if items == nil {
		items = []*Client{}
	}
	c.OK(map[string]any{
		"total":             total,
		"items":             items,
		"clientCount":       len(all),
		"clientOnlineCount": online,
	})
	return nil
}

func handleClientGet(c *Ctx) error {
	id := c.Int("id")
	appStore.mu.RLock()
	cl, ok := appStore.Clients[id]
	appStore.mu.RUnlock()
	if !ok {
		c.Err("未找到客户端")
		return nil
	}
	c.OK(cl)
	return nil
}

func handleClientEditRemark(c *Ctx) error {
	id := c.Int("id")
	appStore.mu.Lock()
	cl, ok := appStore.Clients[id]
	if !ok {
		appStore.mu.Unlock()
		c.Err("client ID not found")
		return nil
	}
	cl.Remark = c.Str("remark")
	err := appStore.saveClientRowLocked(cl)
	appStore.mu.Unlock()
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	c.OKMessage("save success")
	return nil
}

func handleClientDelList(c *Ctx) error {
	id := c.Int("id")
	appStore.deleteClient(id) // 原版：id 不存在也回 delete success（Kali 实测）
	c.OKMessage("delete success")
	return nil
}

// ---------- Listener ----------

// listenerView 复刻 List 的 map 输出（0x18310a0.c）：字段与 map 键一致；ws 模式额外带
// WsConnectAddr（=ConnectAddr；原版在 List 里按 Mode=="ws" 条件添加，结构体本身无此字段）。
func listenerView(l *Listener) map[string]any {
	m := map[string]any{
		"Id":                l.Id,
		"ListenAddr":        l.ListenAddr,
		"ConnectAddr":       l.ConnectAddr,
		"Remark":            l.Remark,
		"Status":            l.Status,
		"Mode":              l.Mode,
		"Vkey":              l.Vkey,
		"EncryptSalt":       l.EncryptSalt,
		"DisconnectTimeout": l.DisconnectTimeout,
		"PingInterval":      l.PingInterval,
		"DNSDomain":         l.DNSDomain,
		"PublicDNS":         l.PublicDNS,
		"MaxDNSsize":        l.MaxDNSsize,
		"OssUrl":            l.OssUrl,
	}
	if l.Mode == "ws" {
		m["WsConnectAddr"] = l.ConnectAddr
	}
	return m
}

// paramStrList 读 JsonGetStrList 风格参数：JSON 数组或单个字符串（空 → nil）。
func paramStrList(c *Ctx, key string) []string {
	v, ok := c.params[key]
	if !ok || v == nil {
		return nil
	}
	switch x := v.(type) {
	case []any:
		out := make([]string, 0, len(x))
		for _, it := range x {
			s := asString(it)
			if s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return x
	case string:
		if x == "" {
			return nil
		}
		return []string{x}
	default:
		s := asString(v)
		if s == "" {
			return nil
		}
		return []string{s}
	}
}

// 130 原版实测的 List 语义（0x18310a0.c）：
//   - total = 仅按 search 过滤后的条数（受 search 影响，不受 status / mode / 分页影响）
//   - items = 在 search 基础上再按 mode 列表（JsonGetStrList，空=不过滤）与 status=true(只在线) 过滤，
//     排序后分页；无结果时 items 为 null（不是 []）
func handleListenerList(c *Ctx) error {
	page, ps := pageArgs(c)
	search := c.Str("search")
	statusOnlyOnline := c.Bool("status")
	// field/order 原版忽略（130 实测）。
	modes := paramStrList(c, "mode")

	appStore.mu.RLock()
	all := make([]*Listener, 0, len(appStore.Listeners))
	for _, l := range appStore.Listeners {
		all = append(all, l)
	}
	appStore.mu.RUnlock()

	kw := strings.ToLower(search)
	base := make([]*Listener, 0, len(all))
	for _, l := range all {
		if kw != "" && !strings.Contains(strings.ToLower(l.Remark+l.Mode+l.ListenAddr+l.ConnectAddr+l.Vkey+l.DNSDomain), kw) {
			continue
		}
		base = append(base, l)
	}
	total := len(base)

	// 原版忽略 field/order（130 实测 order=desc 仍按 Id 升序）。
	sort.SliceStable(base, func(i, j int) bool { return base[i].Id < base[j].Id })

	filtered := make([]*Listener, 0, len(base))
	for _, l := range base {
		if statusOnlyOnline && !l.Status {
			continue
		}
		if len(modes) > 0 {
			hit := false
			for _, m := range modes {
				if strings.EqualFold(l.Mode, m) {
					hit = true
					break
				}
			}
			if !hit {
				continue
			}
		}
		filtered = append(filtered, l)
	}
	// 分页（与原版一致：越界/空页 → nil slice → JSON null）
	start := (page - 1) * ps
	var pageItems []*Listener
	if start < len(filtered) {
		end := start + ps
		if end > len(filtered) {
			end = len(filtered)
		}
		if end > start {
			pageItems = filtered[start:end]
		}
	}
	var views []map[string]any
	for _, l := range pageItems {
		views = append(views, listenerView(l))
	}
	c.OK(map[string]any{"total": total, "items": views})
	return nil
}

// listenerWsAddrErr 复刻 Add/Edit 的 ws 地址校验（0x1833920.c / 0x1833300.c）：
//
//	url.Parse 后 scheme 必须 ws 或 wss，否则 "not websocket url"；
//	RequestURI 以 "/s" 开头 → "not support /s begin url"。
func listenerWsAddrErr(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") {
		return "not websocket url"
	}
	if strings.HasPrefix(u.RequestURI(), "/s") {
		return "not support /s begin url"
	}
	return ""
}

// ListenerController.Add（0x1833920）：
//   - oss 模式先查 config.Bool("vip")，否则 "Not VIP License"；
//   - ws 模式校验/使用 WsConnectAddr 并把它写入 ConnectAddr（结构体无 WsConnectAddr 字段）；
//   - MaxDNSsize 固定 0x200(512)；Id 取全局自增（失败也消耗 Id）；
//   - 随后 LSXidjbuCOe.RWpL1Ui19El 自动启动监听：绑定失败 → 从列表移除并回
//     "listener %d start error addr %s open failed"（130 原版实测）；成功 Status=true 回 "add success"。
func handleListenerAdd(c *Ctx) error {
	l := &Listener{
		ListenAddr:        c.Str("ListenAddr"),
		Remark:            c.Str("Remark"),
		Mode:              c.Str("Mode"),
		Vkey:              c.Str("Vkey"),
		EncryptSalt:       c.Str("EncryptSalt"),
		DisconnectTimeout: c.Int("DisconnectTimeout"),
		PingInterval:      c.Int("PingInterval"),
		DNSDomain:         c.Str("DNSDomain"),
		PublicDNS:         c.Str("PublicDNS"),
		MaxDNSsize:        0x200,
		OssUrl:            c.Str("OssUrl"),
	}
	if l.Mode == "oss" && !appCfg.VIP {
		c.Err("Not VIP License")
		return nil
	}
	if l.Mode == "ws" {
		wsAddr := c.Str("WsConnectAddr")
		if msg := listenerWsAddrErr(wsAddr); msg != "" {
			c.Err(msg)
			return nil
		}
		l.ConnectAddr = wsAddr
	} else {
		l.ConnectAddr = c.Str("ConnectAddr")
	}
	appStore.mu.Lock()
	l.Id = appStore.nextListener
	appStore.nextListener++
	appStore.Listeners[l.Id] = l
	appStore.mu.Unlock()
	if err := StartListenerRuntime(l); err != nil {
		appStore.mu.Lock()
		delete(appStore.Listeners, l.Id)
		_ = appStore.delListenerRowLocked(l.Id)
		appStore.mu.Unlock()
		log.Printf("listener %d add: %v", l.Id, err)
		c.Err(fmt.Sprintf("listener %d start error addr %s open failed", l.Id, l.ListenAddr))
		return nil
	}
	l.Status = true
	appStore.mu.Lock()
	err := appStore.saveListenerRowLocked(l)
	appStore.mu.Unlock()
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	c.OKMessage("add success")
	return nil
}

// ListenerController.Edit（0x1833300）：改字段（MaxDNSsize=512、ws 用 WsConnectAddr→ConnectAddr、
// oss 查 vip）后 UpdateListener；**原版不重启运行中的监听**（130 实测 Edit 后 Status 保持、旧参数继续跑）。
func handleListenerEdit(c *Ctx) error {
	id := c.Int("Id")
	if id == 0 {
		c.Err("id is null")
		return nil
	}
	appStore.mu.Lock()
	l, ok := appStore.Listeners[id]
	if !ok {
		appStore.mu.Unlock()
		c.Err("not found")
		return nil
	}
	mode := c.Str("Mode")
	if mode == "oss" && !appCfg.VIP {
		appStore.mu.Unlock()
		c.Err("Not VIP License")
		return nil
	}
	var connectAddr string
	if mode == "ws" {
		wsAddr := c.Str("WsConnectAddr")
		if msg := listenerWsAddrErr(wsAddr); msg != "" {
			appStore.mu.Unlock()
			c.Err(msg)
			return nil
		}
		connectAddr = wsAddr
	} else {
		connectAddr = c.Str("ConnectAddr")
	}
	l.ListenAddr = c.Str("ListenAddr")
	l.ConnectAddr = connectAddr
	l.Remark = c.Str("Remark")
	l.Mode = mode
	l.Vkey = c.Str("Vkey")
	l.EncryptSalt = c.Str("EncryptSalt")
	l.DisconnectTimeout = c.Int("DisconnectTimeout")
	l.PingInterval = c.Int("PingInterval")
	l.DNSDomain = c.Str("DNSDomain")
	l.PublicDNS = c.Str("PublicDNS")
	l.MaxDNSsize = 0x200
	l.OssUrl = c.Str("OssUrl")
	err := appStore.saveListenerRowLocked(l)
	appStore.mu.Unlock()
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	c.OKMessage("modified success")
	return nil
}

// ListenerController.Start（0x1833200 → EqziEyEDJ5）：
//
//	GetListener → Status 已 true → 报错（推断为 "already start"，对称于 Stop 的 "already stop"）
//	→ 试监听失败 → "start error" → 成功 Status=true、UpdateListener、go StartListener → "start success"
func handleListenerStart(c *Ctx) error {
	id := c.Int("id")
	appStore.mu.Lock()
	l, ok := appStore.Listeners[id]
	if !ok {
		appStore.mu.Unlock()
		c.Err("not found")
		return nil
	}
	if l.Status {
		appStore.mu.Unlock()
		c.Err("already start")
		return nil
	}
	if err := StartListenerRuntime(l); err != nil {
		appStore.mu.Unlock()
		log.Printf("listener %d start: %v", id, err)
		c.Err("start error")
		return nil
	}
	l.Status = true
	err := appStore.saveListenerRowLocked(l)
	appStore.mu.Unlock()
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	c.OKMessage("start success")
	return nil
}

// ListenerController.Stop（0x1833100 → CJ86eczSS6A）：
//
//	GetListener → Status 为 false → "already stop"（由 12 字节常量减法还原）
//	→ Status=false、UpdateListener、StopListener → "stop success"
func handleListenerStop(c *Ctx) error {
	id := c.Int("id")
	appStore.mu.Lock()
	l, ok := appStore.Listeners[id]
	if !ok {
		appStore.mu.Unlock()
		c.Err("not found")
		return nil
	}
	if !l.Status {
		appStore.mu.Unlock()
		c.Err("already stop")
		return nil
	}
	l.Status = false
	err := appStore.saveListenerRowLocked(l)
	appStore.mu.Unlock()
	StopListenerRuntime(id)
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	c.OKMessage("stop success")
	return nil
}

func handleListenerEditRemark(c *Ctx) error {
	id := c.Int("id")
	appStore.mu.Lock()
	l, ok := appStore.Listeners[id]
	if !ok {
		appStore.mu.Unlock()
		c.Err("listener ID not found")
		return nil
	}
	l.Remark = c.Str("remark")
	err := appStore.saveListenerRowLocked(l)
	appStore.mu.Unlock()
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	c.OKMessage("save success")
	return nil
}

func handleListenerDel(c *Ctx) error {
	id := c.Int("id")
	appStore.mu.Lock()
	if _, ok := appStore.Listeners[id]; ok {
		delete(appStore.Listeners, id)
		_ = appStore.delListenerRowLocked(id)
	}
	appStore.mu.Unlock()
	StopListenerRuntime(id)
	// 原版 id 不存在也回 delete success（Kali 实测）。
	c.OKMessage("delete success")
	return nil
}

func handleListenerDelList(c *Ctx) error {
	return handleListenerDel(c)
}

// ---------- Tunnel ----------

// tunnelView 复刻 Tunnel.List（0x18381e0.c）的 map 字段：
// Id/Port/ClientId(Client.Id)/Remark/Mode/Target(Target.TargetStr)/Username/Password/RunStatus/IsConnect(Client.IsConnect)。
func tunnelView(t *Tunnel) map[string]any {
	clientId, isConnect, target := 0, false, ""
	if t.Client != nil {
		clientId, isConnect = t.Client.Id, t.Client.IsConnect
	}
	if t.Target != nil {
		target = t.Target.TargetStr
	} else {
		target = t.TargetAddr
	}
	return map[string]any{
		"Id":        t.Id,
		"Port":      t.Port,
		"ClientId":  clientId,
		"Remark":    t.Remark,
		"Mode":      t.Mode,
		"Target":    target,
		"Username":  t.Username,
		"Password":  t.Password,
		"RunStatus": t.RunStatus,
		"IsConnect": isConnect,
	}
}

func handleTunnelList(c *Ctx) error {
	page, ps := pageArgs(c)
	items, total := appStore.listTunnels(page, ps, c.Str("mode"), c.Str("field"), c.Str("order"), c.Str("search"))
	var views []map[string]any
	for _, t := range items {
		views = append(views, tunnelView(t))
	}
	// 原版空列表返回 items:null（nil slice 编码为 null）。
	c.OK(map[string]any{"total": total, "items": views})
	return nil
}

func handleTunnelEditRemark(c *Ctx) error {
	id := c.Int("id")
	appStore.mu.Lock()
	t, ok := appStore.Tunnels[id]
	if !ok {
		appStore.mu.Unlock()
		c.Err("tunnel ID not found")
		return nil
	}
	t.Remark = c.Str("remark")
	err := appStore.saveTunnelRowLocked(t)
	appStore.mu.Unlock()
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	c.OKMessage("save success")
	return nil
}

func handleTunnelDel(c *Ctx) error {
	tunnelDeleteOne(c.Int("id"))
	c.OKMessage("delete success")
	return nil
}

func handleTunnelDelList(c *Ctx) error {
	tunnelDeleteOne(c.Int("id"))
	c.OKMessage("delete success")
	return nil
}
