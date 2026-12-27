package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// SQLite 持久化（对齐原版 /opt/vshell/db/data.db：4 张表 clients/listeners/tunnels/hosts + WAL）。
// 表结构/列名/顺序与原版 SQLite schema 完全一致；内存仍用 Store 的 map 作为运行时状态，
// 每次 saveLocked 在单事务里全量重写 4 张表（数据量小，和原版 SQL 语义等价且简单可靠）。

const (
	sqliteDDLClients = `CREATE TABLE IF NOT EXISTS clients (
		Id INTEGER PRIMARY KEY,
		IsConnect BOOLEAN,
		VerifyKey TEXT,
		Tp TEXT,
		Addr TEXT,
		Remark TEXT,
		Status BOOLEAN,
		LocalIP TEXT,
		UserName TEXT,
		HostName TEXT,
		Location TEXT,
		OsName TEXT,
		ProcessName TEXT,
		PingCheckTime INTEGER,
		RateLimit INTEGER,
		InletFlow INTEGER,
		ExportFlow INTEGER,
		FlowLimit INTEGER,
		NoStore BOOLEAN,
		NoDisplay BOOLEAN,
		MaxConn INTEGER,
		NowConn INTEGER
	)`
	sqliteDDLHosts = `CREATE TABLE IF NOT EXISTS hosts (
		Id INTEGER PRIMARY KEY,
		Host TEXT,
		HeaderChange TEXT,
		HostChange TEXT,
		Location TEXT,
		Remark TEXT,
		Scheme TEXT,
		CertFilePath TEXT,
		KeyFilePath TEXT,
		NoStore BOOLEAN,
		IsClose BOOLEAN,
		InletFlow INTEGER,
		ExportFlow INTEGER,
		FlowLimit INTEGER,
		ClientId INTEGER,
		TargetStr TEXT,
		HealthCheckTimeout INTEGER,
		HealthMaxFail INTEGER,
		HealthCheckInterval INTEGER,
		HealthNextTime DATETIME,
		HttpHealthUrl TEXT,
		HealthCheckType TEXT,
		HealthCheckTarget TEXT
	)`
	sqliteDDLListeners = `CREATE TABLE IF NOT EXISTS listeners (
		Id INTEGER PRIMARY KEY,
		Status BOOLEAN,
		ListenAddr TEXT,
		ConnectAddr TEXT,
		Remark TEXT,
		Mode TEXT,
		Vkey TEXT,
		EncryptSalt TEXT,
		DisconnectTimeout INTEGER,
		PingInterval INTEGER,
		DNSDomain TEXT,
		PublicDNS TEXT,
		MaxDNSsize INTEGER,
		OssUrl TEXT,
		NoStore BOOLEAN
	)`
	sqliteDDLTunnels = `CREATE TABLE IF NOT EXISTS tunnels (
		Id INTEGER PRIMARY KEY,
		Port INTEGER,
		ServerIp TEXT,
		Mode TEXT,
		Status BOOLEAN,
		RunStatus BOOLEAN,
		ClientId INTEGER,
		Ports TEXT,
		InletFlow INTEGER,
		ExportFlow INTEGER,
		FlowLimit INTEGER,
		Username TEXT,
		Password TEXT,
		Remark TEXT,
		TargetAddr TEXT,
		NoStore BOOLEAN,
		LocalPath TEXT,
		StripPre TEXT,
		HealthCheckTimeout INTEGER,
		HealthMaxFail INTEGER,
		HealthCheckInterval INTEGER,
		HealthNextTime DATETIME,
		HttpHealthUrl TEXT,
		HealthCheckType TEXT,
		HealthCheckTarget TEXT
	)`
)

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func anyToInt64(v any) int64 {
	switch x := v.(type) {
	case nil:
		return 0
	case int64:
		return x
	case float64:
		return int64(x)
	case string:
		n, _ := strconv.ParseInt(x, 10, 64)
		return n
	case []byte:
		n, _ := strconv.ParseInt(string(x), 10, 64)
		return n
	case time.Time:
		return x.Unix()
	}
	return 0
}

// openSQLite 打开/创建 SQLite 库、建表并加载全部记录到内存。
// fresh 表示文件此前不存在（用于首次启动时从旧 JSON state 迁移）。
func openSQLite(s *Store, path string) (fresh bool, err error) {
	if _, statErr := os.Stat(path); os.IsNotExist(statErr) {
		fresh = true
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err = os.MkdirAll(dir, 0o755); err != nil {
			return false, err
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return false, err
	}
	db.SetMaxOpenConns(1)
	for _, p := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA synchronous=NORMAL",
		"PRAGMA busy_timeout=5000",
	} {
		if _, perr := db.Exec(p); perr != nil {
			_ = db.Close()
			return false, fmt.Errorf("sqlite %s: %w", p, perr)
		}
	}
	for _, ddl := range []string{sqliteDDLClients, sqliteDDLHosts, sqliteDDLListeners, sqliteDDLTunnels} {
		if _, err = db.Exec(ddl); err != nil {
			_ = db.Close()
			return false, err
		}
	}
	// 与原版 data.db 一致使用 0600 权限（Windows 上忽略错误）
	_ = os.Chmod(path, 0o600)
	s.db = db
	if err = sqliteLoadLocked(s); err != nil {
		_ = db.Close()
		s.db = nil
		return fresh, err
	}
	return fresh, nil
}

func sqliteLoadLocked(s *Store) error {
	// ---- clients ----
	rows, err := s.db.Query(`SELECT Id,IsConnect,VerifyKey,Tp,Addr,Remark,Status,LocalIP,UserName,HostName,Location,
		OsName,ProcessName,PingCheckTime,RateLimit,InletFlow,ExportFlow,FlowLimit,NoStore,NoDisplay,MaxConn,NowConn FROM clients ORDER BY Id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var c Client
		var isConn, status, noStore, noDisplay int
		var inlet, export, limit int64
		var maxConn, nowConn int64
		if err := rows.Scan(&c.Id, &isConn, &c.VerifyKey, &c.Tp, &c.Addr, &c.Remark, &status,
			&c.LocalIP, &c.UserName, &c.HostName, &c.Location, &c.OsName, &c.ProcessName,
			&c.PingCheckTime, &c.RateLimit, &inlet, &export, &limit, &noStore, &noDisplay, &maxConn, &nowConn); err != nil {
			rows.Close()
			return err
		}
		c.IsConnect = isConn != 0
		c.Status = status != 0
		c.NoStore = noStore != 0
		c.NoDisplay = noDisplay != 0
		c.MaxConn = int(maxConn)
		c.NowConn = int32(nowConn)
		c.Flow = &Flow{ExportFlow: export, InletFlow: inlet, FlowLimit: limit}
		c.Rate = &ClientRate{}
		cp := c
		s.Clients[cp.Id] = &cp
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	// ---- listeners ----
	rows, err = s.db.Query(`SELECT Id,Status,ListenAddr,ConnectAddr,Remark,Mode,Vkey,EncryptSalt,DisconnectTimeout,
		PingInterval,DNSDomain,PublicDNS,MaxDNSsize,OssUrl,NoStore FROM listeners ORDER BY Id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var l Listener
		var status, noStore int
		if err := rows.Scan(&l.Id, &status, &l.ListenAddr, &l.ConnectAddr, &l.Remark, &l.Mode, &l.Vkey,
			&l.EncryptSalt, &l.DisconnectTimeout, &l.PingInterval, &l.DNSDomain, &l.PublicDNS,
			&l.MaxDNSsize, &l.OssUrl, &noStore); err != nil {
			rows.Close()
			return err
		}
		l.Status = status != 0
		l.NoStore = noStore != 0
		lp := l
		s.Listeners[lp.Id] = &lp
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	// ---- tunnels ----
	rows, err = s.db.Query(`SELECT Id,Port,ServerIp,Mode,Status,RunStatus,ClientId,Ports,InletFlow,ExportFlow,FlowLimit,
		Username,Password,Remark,TargetAddr,NoStore,LocalPath,StripPre,HealthCheckTimeout,HealthMaxFail,
		HealthCheckInterval,HealthNextTime,HttpHealthUrl,HealthCheckType,HealthCheckTarget FROM tunnels ORDER BY Id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var t Tunnel
		var status, runStatus, noStore int
		var clientId int64
		var ports string
		var inlet, export, limit int64
		var hNext any
		if err := rows.Scan(&t.Id, &t.Port, &t.ServerIp, &t.Mode, &status, &runStatus, &clientId, &ports,
			&inlet, &export, &limit, &t.Username, &t.Password, &t.Remark, &t.TargetAddr, &noStore,
			&t.LocalPath, &t.StripPre, &t.Health.HealthCheckTimeout, &t.Health.HealthMaxFail,
			&t.Health.HealthCheckInterval, &hNext, &t.Health.HttpHealthUrl, &t.Health.HealthCheckType,
			&t.Health.HealthCheckTarget); err != nil {
			rows.Close()
			return err
		}
		t.Status = status != 0
		t.RunStatus = runStatus != 0
		t.NoStore = noStore != 0
		t.Health.HealthNextTime = anyToInt64(hNext)
		if t.Client == nil && clientId != 0 {
			t.Client = s.Clients[int(clientId)]
		}
		t.Flow = &Flow{ExportFlow: export, InletFlow: inlet, FlowLimit: limit}
		t.Target = &Target{TargetStr: t.TargetAddr}
		tp := t
		s.Tunnels[tp.Id] = &tp
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	// ---- hosts ----
	rows, err = s.db.Query(`SELECT Id,Host,HeaderChange,HostChange,Location,Remark,Scheme,CertFilePath,KeyFilePath,
		NoStore,IsClose,InletFlow,ExportFlow,FlowLimit,ClientId,TargetStr,HealthCheckTimeout,HealthMaxFail,
		HealthCheckInterval,HealthNextTime,HttpHealthUrl,HealthCheckType,HealthCheckTarget FROM hosts ORDER BY Id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var h Host
		var noStore, isClose int
		var inlet, export, limit int64
		var clientId int64
		var targetStr string
		var hNext any
		if err := rows.Scan(&h.Id, &h.Host, &h.HeaderChange, &h.HostChange, &h.Location, &h.Remark,
			&h.Scheme, &h.CertFilePath, &h.KeyFilePath, &noStore, &isClose, &inlet, &export, &limit,
			&clientId, &targetStr, &h.Health.HealthCheckTimeout, &h.Health.HealthMaxFail,
			&h.Health.HealthCheckInterval, &hNext, &h.Health.HttpHealthUrl, &h.Health.HealthCheckType,
			&h.Health.HealthCheckTarget); err != nil {
			rows.Close()
			return err
		}
		h.NoStore = noStore != 0
		h.IsClose = isClose != 0
		h.Health.HealthNextTime = anyToInt64(hNext)
		if h.Client == nil && clientId != 0 {
			h.Client = s.Clients[int(clientId)]
		}
		h.Flow = &Flow{ExportFlow: export, InletFlow: inlet, FlowLimit: limit}
		h.Target = &Target{TargetStr: targetStr}
		hp := h
		s.Hosts[hp.Id] = &hp
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	return nil
}

// saveSQLiteLocked 在单个事务中全量重写 clients/listeners/tunnels/hosts。
func saveSQLiteLocked(s *Store) error {
	if s.db == nil {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// 改为 INSERT OR REPLACE 增量覆盖 + 仅删除已不在内存中的行，避免全表 DELETE 重写的 I/O 放大与页碎片。
	deleteMissing := func(tbl string, ids []int) error {
		if len(ids) == 0 {
			_, err := tx.Exec("DELETE FROM " + tbl)
			return err
		}
		ph := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
		args := make([]any, len(ids))
		for i, v := range ids {
			args[i] = v
		}
		_, err := tx.Exec(fmt.Sprintf("DELETE FROM %s WHERE Id NOT IN (%s)", tbl, ph), args...)
		return err
	}
	cids, lids, tids, hids := []int{}, []int{}, []int{}, []int{}

	// clients
	ci, err := tx.Prepare(`INSERT OR REPLACE INTO clients (Id,IsConnect,VerifyKey,Tp,Addr,Remark,Status,LocalIP,UserName,HostName,
		Location,OsName,ProcessName,PingCheckTime,RateLimit,InletFlow,ExportFlow,FlowLimit,NoStore,NoDisplay,MaxConn,NowConn)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	for _, c := range s.Clients {
		cids = append(cids, c.Id)
		var inlet, export, limit int64
		if c.Flow != nil {
			inlet, export, limit = c.Flow.InletFlow, c.Flow.ExportFlow, c.Flow.FlowLimit
		}
		if _, err := ci.Exec(c.Id, b2i(c.IsConnect), c.VerifyKey, c.Tp, c.Addr, c.Remark, b2i(c.Status),
			c.LocalIP, c.UserName, c.HostName, c.Location, c.OsName, c.ProcessName, c.PingCheckTime,
			c.RateLimit, inlet, export, limit, b2i(c.NoStore), b2i(c.NoDisplay), c.MaxConn, int64(c.NowConn)); err != nil {
			ci.Close()
			if err := deleteMissing("clients", cids); err != nil {
				return err
			}
			return err
		}
	}
	ci.Close()
	if err := deleteMissing("clients", cids); err != nil {
		return err
	}

	// listeners
	li, err := tx.Prepare(`INSERT OR REPLACE INTO listeners (Id,Status,ListenAddr,ConnectAddr,Remark,Mode,Vkey,EncryptSalt,
		DisconnectTimeout,PingInterval,DNSDomain,PublicDNS,MaxDNSsize,OssUrl,NoStore) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	for _, l := range s.Listeners {
		lids = append(lids, l.Id)
		if _, err := li.Exec(l.Id, b2i(l.Status), l.ListenAddr, l.ConnectAddr, l.Remark, l.Mode, l.Vkey,
			l.EncryptSalt, l.DisconnectTimeout, l.PingInterval, l.DNSDomain, l.PublicDNS, l.MaxDNSsize,
			l.OssUrl, b2i(l.NoStore)); err != nil {
			li.Close()
			if err := deleteMissing("listeners", lids); err != nil {
				return err
			}
			return err
		}
	}
	li.Close()
	if err := deleteMissing("listeners", lids); err != nil {
		return err
	}

	// tunnels
	ti, err := tx.Prepare(`INSERT OR REPLACE INTO tunnels (Id,Port,ServerIp,Mode,Status,RunStatus,ClientId,Ports,InletFlow,ExportFlow,
		FlowLimit,Username,Password,Remark,TargetAddr,NoStore,LocalPath,StripPre,HealthCheckTimeout,HealthMaxFail,
		HealthCheckInterval,HealthNextTime,HttpHealthUrl,HealthCheckType,HealthCheckTarget) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	for _, t := range s.Tunnels {
		tids = append(tids, t.Id)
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
		if _, err := ti.Exec(t.Id, t.Port, t.ServerIp, t.Mode, b2i(t.Status), b2i(t.RunStatus), clientId, "",
			inlet, export, limit, t.Username, t.Password, t.Remark, target, b2i(t.NoStore), t.LocalPath,
			t.StripPre, t.Health.HealthCheckTimeout, t.Health.HealthMaxFail, t.Health.HealthCheckInterval,
			t.Health.HealthNextTime, t.Health.HttpHealthUrl, t.Health.HealthCheckType, t.Health.HealthCheckTarget); err != nil {
			ti.Close()
			if err := deleteMissing("tunnels", tids); err != nil {
				return err
			}
			return err
		}
	}
	ti.Close()
	if err := deleteMissing("tunnels", tids); err != nil {
		return err
	}

	// hosts
	hi, err := tx.Prepare(`INSERT OR REPLACE INTO hosts (Id,Host,HeaderChange,HostChange,Location,Remark,Scheme,CertFilePath,
		KeyFilePath,NoStore,IsClose,InletFlow,ExportFlow,FlowLimit,ClientId,TargetStr,HealthCheckTimeout,HealthMaxFail,
		HealthCheckInterval,HealthNextTime,HttpHealthUrl,HealthCheckType,HealthCheckTarget) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	for _, h := range s.Hosts {
		hids = append(hids, h.Id)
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
		if _, err := hi.Exec(h.Id, h.Host, h.HeaderChange, h.HostChange, h.Location, h.Remark, h.Scheme,
			h.CertFilePath, h.KeyFilePath, b2i(h.NoStore), b2i(h.IsClose), inlet, export, limit, clientId,
			target, h.Health.HealthCheckTimeout, h.Health.HealthMaxFail, h.Health.HealthCheckInterval,
			h.Health.HealthNextTime, h.Health.HttpHealthUrl, h.Health.HealthCheckType, h.Health.HealthCheckTarget); err != nil {
			hi.Close()
			if err := deleteMissing("hosts", hids); err != nil {
				return err
			}
			return err
		}
	}
	hi.Close()
	if err := deleteMissing("hosts", hids); err != nil {
		return err
	}

	return tx.Commit()
}

// migrateLegacyJSON 首次创建 SQLite 库时，若存在旧版 JSON state（默认 data/state.json 或同目录
// state.json），则把旧数据导入新库，避免升级丢配置。
func migrateLegacyJSON(s *Store, dbPath string) bool {
	cands := []string{
		filepath.Join(filepath.Dir(filepath.Dir(dbPath)), "data", "state.json"),
		filepath.Join(filepath.Dir(dbPath), "state.json"),
	}
	for _, p := range cands {
		b, err := os.ReadFile(p)
		if err != nil || len(b) == 0 {
			continue
		}
		var tmp Store
		if err := json.Unmarshal(b, &tmp); err != nil {
			continue
		}
		if len(tmp.Clients) == 0 && len(tmp.Listeners) == 0 && len(tmp.Tunnels) == 0 && len(tmp.Hosts) == 0 {
			continue
		}
		if tmp.Clients != nil {
			s.Clients = tmp.Clients
		}
		if tmp.Listeners != nil {
			s.Listeners = tmp.Listeners
		}
		if tmp.Tunnels != nil {
			s.Tunnels = tmp.Tunnels
		}
		if tmp.Hosts != nil {
			s.Hosts = tmp.Hosts
		}
		return true
	}
	return false
}
