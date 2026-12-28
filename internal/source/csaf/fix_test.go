package csaf

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dune/internal/db"
	"dune/internal/source"
)

func TestFixFromRemediations(t *testing.T) {
	for _, tc := range []struct {
		cats []string
		want string
	}{
		{nil, ""},
		{[]string{"workaround", "mitigation"}, ""},
		{[]string{"vendor_fix"}, "vendor fix"},
		{[]string{"none_available", "vendor_fix"}, "vendor fix"},
		{[]string{"no_fix_planned"}, "no fix"},
		{[]string{"none_available", "workaround"}, "no fix"},
	} {
		var rs []Remediation
		for _, c := range tc.cats {
			rs = append(rs, Remediation{Category: c})
		}
		if got := Fix(rs); got != tc.want {
			t.Errorf("Fix(%v)=%q want %q", tc.cats, got, tc.want)
		}
	}
	if got := AdvisoryStatus(map[string][]string{"known_affected": {"a", "b"}}, []Remediation{{Category: "vendor_fix"}}); got != "affected 2 · vendor fix" {
		t.Errorf("AdvisoryStatus=%q", got)
	}
}

func TestRewindRereadsStoredWindow(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ps := []Provider{
		{Name: "a", Directory: "https://a.invalid/"},
		{Name: "b", ROLIE: "https://b.invalid/feed.json", Backfill: 7 * 24 * time.Hour},
		{Name: "c", Directory: "https://c.invalid/"}, // nothing stored
		{Name: "d", Directory: "https://d.invalid/"}, // cursor already earlier
	}
	for _, q := range []string{
		`INSERT INTO cves(id,title,description) VALUES('CVE-2026-1','t','d')`,
		`INSERT INTO advisories(source,advisory_id,cve_id,first_seen) VALUES('a','1','CVE-2026-1','2026-12-19T19:07:16.160294Z'),('a','2','CVE-2026-1','2026-12-20T10:00:00Z'),('b','1','CVE-2026-1','2026-12-20T09:56:22Z'),('d','1','CVE-2026-1','2026-12-20T00:00:00Z')`,
		`INSERT INTO kv_state(key,value) VALUES('csaf_cursor_a','2026-12-20T00:00:00Z'),('csaf_cursor_b','2026-12-18T00:00:00Z'),('csaf_cursor_d','2020-01-01T00:00:00Z')`,
		`INSERT INTO http_cache(url,etag) VALUES('https://a.invalid/changes.csv','x'),('https://b.invalid/feed.json','y'),('https://d.invalid/changes.csv','z')`,
	} {
		if _, err = d.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Rewind(t.Context(), d, ps, nil)
	if err != nil || strings.Join(got, ",") != "a,b" {
		t.Fatalf("rewound %v, %v", got, err)
	}
	want := map[string]string{"a": "2026-11-18T19:07:16Z", "b": "2026-12-12T09:56:22Z", "d": "2020-01-01T00:00:00Z"}
	for p, w := range want {
		if c := source.State(t.Context(), d, "csaf_cursor_"+p); c != w {
			t.Errorf("%s cursor = %q, want %q", p, c, w)
		}
	}
	var n int
	d.QueryRow(`SELECT count(*) FROM http_cache`).Scan(&n)
	if n != 1 {
		t.Errorf("index validators left = %d, want 1 (provider d)", n)
	}
	if got, _ := Rewind(t.Context(), d, ps, []string{"b"}); len(got) != 0 {
		t.Errorf("second rewind of b should be a no-op, got %v", got)
	}
}
