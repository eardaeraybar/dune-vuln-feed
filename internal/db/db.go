package db

import (
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Open opens the single write connection. busy_timeout makes a write wait
// for a lock held by another process (e.g. a `dune csaf-refetch` run
// next to the server) instead of failing at once with SQLITE_BUSY. It is set
// in the DSN so a reopened connection gets it too.
func Open(path string) (*sql.DB, error) {
	if strings.Contains(path, "?") || strings.HasPrefix(path, "file:") {
		return nil, fmt.Errorf("db: unsupported path %q", path)
	}
	d, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(30000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	d.SetMaxOpenConns(1)
	if _, err = d.Exec("PRAGMA journal_mode=WAL"); err != nil {
		d.Close()
		return nil, err
	}
	if _, err = d.Exec("PRAGMA foreign_keys=ON"); err != nil {
		d.Close()
		return nil, err
	}
	if err = applyMigrations(d); err != nil {
		d.Close()
		return nil, err
	}
	if _, err = d.Exec(`UPDATE source_runs SET status='error',error='abandoned' WHERE status='running' AND started_at < ?`, time.Now().UTC().Add(-6*time.Hour).Format(time.RFC3339Nano)); err != nil {
		d.Close()
		return nil, fmt.Errorf("mark abandoned source runs: %w", err)
	}
	return d, nil
}

// OpenReader opens a read-only pool on a database that Open has already
// migrated. In WAL mode readers never wait for the writer, so web pages stay
// fast while the collector holds the single write connection.
func OpenReader(path string, conns int) (*sql.DB, error) {
	dsn := "file:" + path + "?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)"
	if strings.Contains(path, "?") || strings.HasPrefix(path, "file:") {
		return nil, fmt.Errorf("reader: unsupported path %q", path)
	}
	d, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	d.SetMaxOpenConns(conns)
	d.SetMaxIdleConns(conns)
	if err = d.Ping(); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

func applyMigrations(d *sql.DB) error {
	if _, err := d.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version TEXT PRIMARY KEY,
		applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	entries, err := fs.ReadDir(migrations, "migrations")
	if err != nil {
		return fmt.Errorf("read migrations: %w", err)
	}
	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".sql") {
			files = append(files, entry.Name())
		}
	}
	sort.Strings(files)
	for _, name := range files {
		var applied int
		if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = ?`, name).Scan(&applied); err != nil {
			return fmt.Errorf("check migration %s: %w", name, err)
		}
		if applied != 0 {
			continue
		}
		script, err := migrations.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}
		tx, err := d.Begin()
		if err != nil {
			return fmt.Errorf("begin migration %s: %w", name, err)
		}
		if _, err = tx.Exec(string(script)); err == nil {
			_, err = tx.Exec(`INSERT INTO schema_migrations(version) VALUES (?)`, name)
		}
		if err != nil {
			tx.Rollback()
			return fmt.Errorf("apply migration %s: %w", name, err)
		}
		if err = tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %s: %w", name, err)
		}
	}
	return nil
}
