package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSQLiteStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "db", "data.db")
	s := newStore(dbPath)
	if s.db == nil || s.jsonMode {
		t.Fatal("expected sqlite mode")
	}
	c := &Client{Id: 1, VerifyKey: "vk", Tp: "tcp", Addr: "1.2.3.4", Remark: "r", Status: true, IsConnect: true,
		OsName: "windows_amd64", Flow: &Flow{InletFlow: 10, ExportFlow: 20, FlowLimit: 30}, Rate: &ClientRate{}, MaxConn: 5}
	l := &Listener{Id: 1, ListenAddr: "0.0.0.0:8084", ConnectAddr: "1.2.3.4:8084", Remark: "L", Status: true, Mode: "tcp",
		Vkey: "v", EncryptSalt: "s", DisconnectTimeout: 30, PingInterval: 10, MaxDNSsize: 512}
	tu := &Tunnel{Id: 1, Port: 1080, ServerIp: "127.0.0.1", Mode: "socks5", Status: true, RunStatus: true, Client: c,
		Remark: "T", TargetAddr: "1.1.1.1:80", Flow: &Flow{InletFlow: 1, ExportFlow: 2, FlowLimit: 3},
		Target: &Target{TargetStr: "1.1.1.1:80"}, LocalPath: "/a", StripPre: "/b",
		Health: Health{HealthCheckTimeout: 5, HealthMaxFail: 2, HealthCheckInterval: 7, HttpHealthUrl: "http://x", HealthCheckType: "http", HealthCheckTarget: "y"}}
	h := &Host{Id: 1, Host: "a.com", HeaderChange: "h1", HostChange: "h2", Scheme: "https", CertFilePath: "c", KeyFilePath: "k",
		Remark: "H", Client: c, Target: &Target{TargetStr: "127.0.0.1:8080"}, Flow: &Flow{InletFlow: 4, ExportFlow: 5, FlowLimit: 6},
		Health: Health{HealthCheckTimeout: 9}}
	s.Clients[1] = c
	s.Listeners[1] = l
	s.Tunnels[1] = tu
	s.Hosts[1] = h
	if err := s.saveLocked(); err != nil {
		t.Fatal(err)
	}
	_ = s.db.Close()

	s2 := newStore(dbPath)
	defer s2.db.Close()
	c2 := s2.Clients[1]
	if c2 == nil || c2.VerifyKey != "vk" || c2.Addr != "1.2.3.4" || c2.Status != true || c2.IsConnect != false {
		t.Fatalf("client reload mismatch: %+v", c2)
	}
	if c2.Flow == nil || c2.Flow.InletFlow != 10 || c2.Flow.ExportFlow != 20 || c2.Flow.FlowLimit != 30 || c2.Rate == nil || c2.MaxConn != 5 {
		t.Fatalf("client flow reload mismatch: %+v", c2)
	}
	l2 := s2.Listeners[1]
	if l2 == nil || l2.Remark != "L" || l2.Status != false || l2.ConnectAddr != "1.2.3.4:8084" || l2.MaxDNSsize != 512 {
		t.Fatalf("listener reload mismatch: %+v", l2)
	}
	t2 := s2.Tunnels[1]
	if t2 == nil || t2.Client == nil || t2.Client.Id != 1 || t2.TargetAddr != "1.1.1.1:80" || t2.Port != 1080 || !t2.RunStatus {
		t.Fatalf("tunnel reload mismatch: %+v", t2)
	}
	if t2.Health.HealthCheckTimeout != 5 || t2.Health.HttpHealthUrl != "http://x" || t2.Flow == nil || t2.Flow.FlowLimit != 3 {
		t.Fatalf("tunnel health/flow reload mismatch: %+v", t2)
	}
	h2 := s2.Hosts[1]
	if h2 == nil || h2.Client == nil || h2.Client.Id != 1 || h2.Target == nil || h2.Target.TargetStr != "127.0.0.1:8080" ||
		h2.HeaderChange != "h1" || h2.Flow == nil || h2.Flow.ExportFlow != 5 || h2.Health.HealthCheckTimeout != 9 {
		t.Fatalf("host reload mismatch: %+v", h2)
	}
	// 删除持久化
	delete(s2.Clients, 1)
	if err := s2.saveLocked(); err != nil {
		t.Fatal(err)
	}
	_ = s2.db.Close()
	s3 := newStore(dbPath)
	defer s3.db.Close()
	if len(s3.Clients) != 0 {
		t.Fatalf("delete not persisted: %v", len(s3.Clients))
	}
}

func TestSQLiteMigratesLegacyJSON(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "data"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "db"), 0o755)
	legacy := `{"clients":{"2":{"Id":2,"Tp":"tcp","Addr":"9.9.9.9","Status":true}},"listeners":{"3":{"Id":3,"Remark":"old","Mode":"tcp","Status":true,"ListenAddr":"0.0.0.0:9000","ConnectAddr":"1.1.1.1:9000"}},"tunnels":{},"hosts":{}}`
	if err := os.WriteFile(filepath.Join(dir, "data", "state.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newStore(filepath.Join(dir, "db", "data.db"))
	defer s.db.Close()
	if s.Clients[2] == nil || s.Clients[2].Addr != "9.9.9.9" || s.Clients[2].IsConnect {
		t.Fatalf("legacy client not migrated: %+v", s.Clients[2])
	}
	if s.Listeners[3] == nil || s.Listeners[3].Remark != "old" || s.Listeners[3].Status {
		t.Fatalf("legacy listener not migrated: %+v", s.Listeners[3])
	}
}
