package server

// 单行持久化接口（对齐原版 ORM 按事件单行 Insert/Update/Delete）：
// 业务运行期不再通过 saveLocked 全表遍历 + NOT IN 删除重写 4 张表，而是只写本次变更的单行记录。
// 所有 *_Locked 方法调用方须已持有 appStore.mu 写锁（或确保不与并发 map 写冲突）。

const (
	upsertClientSQL = `INSERT OR REPLACE INTO clients (Id,IsConnect,VerifyKey,Tp,Addr,Remark,Status,LocalIP,UserName,HostName,
		Location,OsName,ProcessName,PingCheckTime,RateLimit,InletFlow,ExportFlow,FlowLimit,NoStore,NoDisplay,MaxConn,NowConn)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
	upsertListenerSQL = `INSERT OR REPLACE INTO listeners (Id,Status,ListenAddr,ConnectAddr,Remark,Mode,Vkey,EncryptSalt,
		DisconnectTimeout,PingInterval,DNSDomain,PublicDNS,MaxDNSsize,OssUrl,NoStore) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
	upsertTunnelSQL = `INSERT OR REPLACE INTO tunnels (Id,Port,ServerIp,Mode,Status,RunStatus,ClientId,Ports,InletFlow,ExportFlow,
		FlowLimit,Username,Password,Remark,TargetAddr,NoStore,LocalPath,StripPre,HealthCheckTimeout,HealthMaxFail,
		HealthCheckInterval,HealthNextTime,HttpHealthUrl,HealthCheckType,HealthCheckTarget) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
	upsertHostSQL = `INSERT OR REPLACE INTO hosts (Id,Host,HeaderChange,HostChange,Location,Remark,Scheme,CertFilePath,
		KeyFilePath,NoStore,IsClose,InletFlow,ExportFlow,FlowLimit,ClientId,TargetStr,HealthCheckTimeout,HealthMaxFail,
		HealthCheckInterval,HealthNextTime,HttpHealthUrl,HealthCheckType,HealthCheckTarget) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
)

func (s *Store) execRowQuery(sql string, args ...any) error {
	if s.path == "" {
		return nil
	}
	if s.jsonMode || s.db == nil {
		return s.saveLocked()
	}
	_, err := s.db.Exec(sql, args...)
	return err
}

func clientRowArgs(c *Client) []any {
	var inlet, export, limit int64
	if c.Flow != nil {
		inlet, export, limit = c.Flow.InletFlow, c.Flow.ExportFlow, c.Flow.FlowLimit
	}
	return []any{c.Id, b2i(c.IsConnect), c.VerifyKey, c.Tp, c.Addr, c.Remark, b2i(c.Status),
		c.LocalIP, c.UserName, c.HostName, c.Location, c.OsName, c.ProcessName, c.PingCheckTime,
		c.RateLimit, inlet, export, limit, b2i(c.NoStore), b2i(c.NoDisplay), c.MaxConn, int64(c.NowConn)}
}

func listenerRowArgs(l *Listener) []any {
	return []any{l.Id, b2i(l.Status), l.ListenAddr, l.ConnectAddr, l.Remark, l.Mode, l.Vkey,
		l.EncryptSalt, l.DisconnectTimeout, l.PingInterval, l.DNSDomain, l.PublicDNS, l.MaxDNSsize,
		l.OssUrl, b2i(l.NoStore)}
}

func tunnelRowArgs(t *Tunnel) []any {
	clientId := 0
	if t.Client != nil {
		clientId = t.Client.Id
	}
	var inlet, export, limit int64
	if t.Flow != nil {
		inlet, export, limit = t.Flow.InletFlow, t.Flow.ExportFlow, t.Flow.FlowLimit
	}
	target := t.TargetAddr
	if t.Target != nil && t.Target.TargetStr != "" {
		target = t.Target.TargetStr
	}
	return []any{t.Id, t.Port, t.ServerIp, t.Mode, b2i(t.Status), b2i(t.RunStatus), clientId, "",
		inlet, export, limit, t.Username, t.Password, t.Remark, target, b2i(t.NoStore), t.LocalPath,
		t.StripPre, t.Health.HealthCheckTimeout, t.Health.HealthMaxFail, t.Health.HealthCheckInterval,
		t.Health.HealthNextTime, t.Health.HttpHealthUrl, t.Health.HealthCheckType, t.Health.HealthCheckTarget}
}

func hostRowArgs(h *Host) []any {
	clientId := 0
	if h.Client != nil {
		clientId = h.Client.Id
	}
	var inlet, export, limit int64
	if h.Flow != nil {
		inlet, export, limit = h.Flow.InletFlow, h.Flow.ExportFlow, h.Flow.FlowLimit
	}
	target := ""
	if h.Target != nil {
		target = h.Target.TargetStr
	}
	return []any{h.Id, h.Host, h.HeaderChange, h.HostChange, h.Location, h.Remark, h.Scheme,
		h.CertFilePath, h.KeyFilePath, b2i(h.NoStore), b2i(h.IsClose), inlet, export, limit, clientId,
		target, h.Health.HealthCheckTimeout, h.Health.HealthMaxFail, h.Health.HealthCheckInterval,
		h.Health.HealthNextTime, h.Health.HttpHealthUrl, h.Health.HealthCheckType, h.Health.HealthCheckTarget}
}

// ---- 已持有 appStore.mu 写锁时调用 ----

func (s *Store) saveClientRowLocked(c *Client) error {
	if c == nil {
		return nil
	}
	// 防复活保护：若该客户端记录已被删除（不在内存表中或已被替换为新对象），
	// 旧连接断开 defer 等持有的陈旧指针不得再 UPSERT 回数据库。
	if cur, ok := s.Clients[c.Id]; !ok || cur != c {
		return nil
	}
	if s.path != "" && (s.jsonMode || s.db == nil) {
		return s.saveLocked()
	}
	return s.execRowQuery(upsertClientSQL, clientRowArgs(c)...)
}

func (s *Store) delClientRowLocked(id int) error {
	if s.path != "" && (s.jsonMode || s.db == nil) {
		return s.saveLocked()
	}
	return s.execRowQuery(`DELETE FROM clients WHERE Id=?`, id)
}

func (s *Store) saveListenerRowLocked(l *Listener) error {
	if l == nil {
		return nil
	}
	if s.path != "" && (s.jsonMode || s.db == nil) {
		return s.saveLocked()
	}
	return s.execRowQuery(upsertListenerSQL, listenerRowArgs(l)...)
}

func (s *Store) delListenerRowLocked(id int) error {
	if s.path != "" && (s.jsonMode || s.db == nil) {
		return s.saveLocked()
	}
	return s.execRowQuery(`DELETE FROM listeners WHERE Id=?`, id)
}

func (s *Store) saveTunnelRowLocked(t *Tunnel) error {
	if t == nil {
		return nil
	}
	if s.path != "" && (s.jsonMode || s.db == nil) {
		return s.saveLocked()
	}
	return s.execRowQuery(upsertTunnelSQL, tunnelRowArgs(t)...)
}

func (s *Store) delTunnelRowLocked(id int) error {
	if s.path != "" && (s.jsonMode || s.db == nil) {
		return s.saveLocked()
	}
	return s.execRowQuery(`DELETE FROM tunnels WHERE Id=?`, id)
}

func (s *Store) saveHostRowLocked(h *Host) error {
	if h == nil {
		return nil
	}
	if s.path != "" && (s.jsonMode || s.db == nil) {
		return s.saveLocked()
	}
	return s.execRowQuery(upsertHostSQL, hostRowArgs(h)...)
}

func (s *Store) delHostRowLocked(id int) error {
	if s.path != "" && (s.jsonMode || s.db == nil) {
		return s.saveLocked()
	}
	return s.execRowQuery(`DELETE FROM hosts WHERE Id=?`, id)
}

// ---- 未持有锁的外部调用包装（自动加锁） ----

func (s *Store) saveClientRow(c *Client) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveClientRowLocked(c)
}

func (s *Store) saveTunnelRow(t *Tunnel) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveTunnelRowLocked(t)
}
