package web

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"dune/internal/account"
	"dune/internal/db"
	"dune/internal/store"
)

func TestSessionLookupDoesNotWaitForWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	w, err := db.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	r, err := db.OpenReader(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err = w.Exec(`INSERT INTO users(id,username,role,password_hash,must_change,created_at) VALUES(1,'a','admin','x',0,'2026-01-01')`); err != nil {
		t.Fatal(err)
	}
	accounts := account.Store{DB: w, Read: r}
	tok, err := accounts.CreateSession(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	// A collector transaction holds the only write connection.
	tx, err := w.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(`UPDATE users SET username='b'`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if v, err := accounts.GetSession(ctx, tok); err != nil || v.Owner != 1 {
		t.Fatalf("session during a write transaction: %+v, %v", v, err)
	}
	tx.Rollback()
	if err = accounts.DeleteSession(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if _, err = accounts.GetSession(ctx, tok); err != account.ErrNotFound {
		t.Fatalf("signed-out session: %v", err)
	}
}

func TestOverviewCache(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	now := time.Date(2026, 12, 24, 20, 58, 0, 0, time.UTC) // 23:58 in Türkiye
	s := Server{Store: store.Store{DB: d}, Overview: &OverviewCache{}, Now: func() time.Time { return now }}
	load := func() *overviewData {
		v, err := s.overview(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	first := load()
	if load() != first {
		t.Fatal("a fresh overview was computed again")
	}
	now = now.Add(2*time.Minute + time.Second)
	second := load()
	if second == first {
		t.Fatal("yesterday's overview was reused after midnight")
	}
	// A result computed before a change must not be kept after it.
	_, gen := s.Overview.get()
	s.Overview.forget()
	s.Overview.put(second, gen)
	if v, _ := s.Overview.get(); v != nil {
		t.Fatal("an outdated overview was stored")
	}
}
