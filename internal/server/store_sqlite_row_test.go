package server

import (
	"path/filepath"
	"testing"
)

func TestSQLiteRowLevelPersistence(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "db", "data.db")
	s := newStore(dbPath)
	if s.db == nil {
		t.Fatal("expected sqlite db")
	}
	c1 := &Client{Id: 1, VerifyKey: "k1", Tp: "tcp", Status: true, IsConnect: true, Flow: &Flow{}, Rate: &ClientRate{}}
	c2 := &Client{Id: 2, VerifyKey: "k2", Tp: "tcp", Status: true, IsConnect: true, Flow: &Flow{}, Rate: &ClientRate{}}
	s.Clients[1], s.Clients[2] = c1, c2
	if err := s.saveClientRowLocked(c1); err != nil {
		t.Fatal(err)
	}
	if err := s.saveClientRowLocked(c2); err != nil {
		t.Fatal(err)
	}

	// 直接改内存中 c1/c2 而不落库：c2 内存改动不应被 c1 的单行落盘顺带写入 SQLite（验证无全表连带写放大）。
	c1.Remark = "persisted-c1"
	c2.Remark = "mem-only-c2"
	s.mu.Lock()
	if err := s.saveClientRowLocked(c1); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	s.mu.Unlock()

	var r1, r2 string
	if err := s.db.QueryRow("SELECT Remark FROM clients WHERE Id=1").Scan(&r1); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow("SELECT Remark FROM clients WHERE Id=2").Scan(&r2); err != nil {
		t.Fatal(err)
	}
	if r1 != "persisted-c1" || r2 != "" {
		t.Fatalf("row isolation failed: r1=%q r2=%q (want persisted-c1 and empty)", r1, r2)
	}

	// 单行删除立即持久化，不影响其它行
	s.mu.Lock()
	delete(s.Clients, 1)
	if err := s.delClientRowLocked(1); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	s.mu.Unlock()
	var cnt int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM clients WHERE Id=1").Scan(&cnt); err != nil || cnt != 0 {
		t.Fatalf("row delete failed: cnt=%d err=%v", cnt, err)
	}
	_ = s.db.Close()

	s2 := newStore(dbPath)
	defer s2.db.Close()
	if s2.Clients[1] != nil || s2.Clients[2] == nil {
		t.Fatalf("reload mismatch: clients=%v", s2.Clients)
	}
}

func TestSQLiteDeletedClientNotRevivedByStalePointer(t *testing.T) {
	dir := t.TempDir()
	s := newStore(filepath.Join(dir, "db", "data.db"))
	if s.db == nil { t.Fatal("expected sqlite db") }
	t.Cleanup(func() { _ = s.db.Close() })
	c := &Client{Id: 7, VerifyKey: "k7", Tp: "tcp", Status: true, IsConnect: true, Flow: &Flow{}, Rate: &ClientRate{}}
	s.mu.Lock()
	s.Clients[c.Id] = c
	_ = s.saveClientRowLocked(c)
	s.mu.Unlock()

	// 删除记录
	s.deleteClient(7)

	// 旧连接断开 defer 持有旧指针试图写回（IsConnect=false）
	c.IsConnect = false
	_ = s.saveClientRow(c)

	rows, err := queryClientIDs(s)
	if err != nil { t.Fatal(err) }
	for _, id := range rows {
		if id == 7 { t.Fatalf("deleted client 7 was revived in SQLite: %v", rows) }
	}
}

func queryClientIDs(s *Store) ([]int, error) {
	rows, err := s.db.Query("SELECT Id FROM clients")
	if err != nil { return nil, err }
	defer rows.Close()
	var ids []int
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil { return nil, err }
		ids = append(ids, id)
	}
	return ids, nil
}
