package db

import (
	"path/filepath"
	"testing"
)

func TestOpenAppliesMigrationsOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.sqlite")
	for range 2 {
		d, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		var applied int
		if err := d.QueryRow(`SELECT count(*) FROM schema_migrations`).Scan(&applied); err != nil {
			t.Fatal(err)
		}
		files, _ := migrations.ReadDir("migrations")
		if applied != len(files) {
			t.Fatalf("migration count = %d, want %d", applied, len(files))
		}
		var tables int
		if err := d.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN
			('cves','kev','epss','exploits','risk','events','source_runs','users','sessions','subscriptions','deliveries')`).Scan(&tables); err != nil {
			t.Fatal(err)
		}
		if tables != 11 { // login_tokens dropped by 014
			t.Fatalf("core table count = %d, want 11", tables)
		}
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSchemaHasJSONFieldsAndNoEventPayloadUnique(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, column := range []string{"cwe", "vendors", "products", "references"} {
		var found int
		if err := d.QueryRow(`SELECT count(*) FROM pragma_table_info('cves') WHERE name = ?`, column).Scan(&found); err != nil {
			t.Fatal(err)
		}
		if found != 1 {
			t.Errorf("cves.%s missing", column)
		}
	}
	if _, err := d.Exec(`INSERT INTO events(cve_id,type,payload,created_at) VALUES ('CVE-1','epss_jump','{}','a'),('CVE-1','epss_jump','{}','b')`); err != nil {
		t.Fatalf("same event payload should allow later legitimate event: %v", err)
	}
}

func TestReaderIsReadOnlyAndConcurrentWithWriter(t *testing.T) {
	path := t.TempDir() + "/r.db"
	w, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	r, err := OpenReader(path, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := r.Exec(`INSERT INTO kv_state(key,value) VALUES('x','y')`); err == nil {
		t.Fatal("reader accepted a write")
	}
	tx, err := w.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO kv_state(key,value) VALUES('a','b')`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := r.QueryRow(`SELECT count(*) FROM kv_state`).Scan(&n); err != nil {
		t.Fatalf("reader blocked by open write tx: %v", err)
	}
	tx.Commit()
}

// Rows from the old MSRC CVRF reader (monthly ids) take the CSAF id, so the
// CSAF reader updates them instead of adding a second Microsoft row per CVE.
func TestMSRCAdvisoryIDsMigrateToCSAF(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, q := range []string{
		`INSERT INTO cves(id) VALUES('CVE-2026-0001'),('CVE-2026-0002')`,
		`INSERT INTO advisories(source,advisory_id,cve_id,first_seen) VALUES
			('msrc','2026-Nov','CVE-2026-0001','t'),('msrc','2026-Dec','CVE-2026-0001','t'),
			('msrc','msrc_CVE-2026-0002','CVE-2026-0002','t'),('redhat','2026-Dec','CVE-2026-0002','t')`,
	} {
		if _, err = d.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	sql, err := migrations.ReadFile("migrations/020_msrc_csaf.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.Exec(string(sql)); err != nil {
		t.Fatal(err)
	}
	rows, err := d.Query(`SELECT source||' '||advisory_id FROM advisories ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var v string
		_ = rows.Scan(&v)
		got = append(got, v)
	}
	want := []string{"msrc msrc_CVE-2026-0001", "msrc msrc_CVE-2026-0002", "redhat 2026-Dec"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
