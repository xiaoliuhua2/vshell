package server

// 扩展接口 client/setlimit：设置指定客户端的速率限制（KB/s，0 不限）与最大并发隧道连接数（0 不限）。
// 原版 SQLite 表含 RateLimit/MaxConn 字段但原版管理面板无独立输入入口，此处补齐自研可控入口。

func init() {
	register("ClientController", "SetLimit", handleClientSetLimit)
}

func handleClientSetLimit(c *Ctx) error {
	id := c.Int("Id")
	appStore.mu.Lock()
	cl, ok := appStore.Clients[id]
	if !ok {
		appStore.mu.Unlock()
		c.Err("not found")
		return nil
	}
	if _, has := c.params["RateLimit"]; has {
		cl.RateLimit = c.Int("RateLimit")
	}
	if _, has := c.params["MaxConn"]; has {
		cl.MaxConn = c.Int("MaxConn")
	}
	err := appStore.saveClientRowLocked(cl)
	appStore.mu.Unlock()
	if err != nil {
		c.Err(err.Error())
		return nil
	}
	c.OKMessage("modified success")
	return nil
}
