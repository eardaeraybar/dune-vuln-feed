package db

import (
	"path/filepath"
	"testing"
	"time"
)

// A second writer (another process, e.g. csaf-refetch next to the server)
// must wait for the lock instead of failing at once with SQLITE_BUSY.
func TestOpenWaitsForWriteLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "busy.db")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err = a.Exec(`CREATE TABLE t (x INTEGER)`); err != nil {
		t.Fatal(err)
	}
	tx, err := a.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(`INSERT INTO t VALUES (1)`); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		tx.Commit()
	}()
	if _, err = b.Exec(`INSERT INTO t VALUES (2)`); err != nil {
		t.Fatalf("second writer did not wait for the lock: %v", err)
	}
	var fk int
	if err = b.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("foreign_keys=%d err=%v", fk, err)
	}
}
