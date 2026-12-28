package csaf

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"dune/internal/db"
	"dune/internal/source"
	"dune/internal/source/sourcetest"
	"dune/internal/store"
)

var fetchClock = func() time.Time { return time.Date(2026, 12, 19, 20, 0, 0, 0, time.UTC) }

func fetchSetup(t *testing.T, known ...string) store.Store {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st := store.Store{DB: d}
	for _, id := range known {
		if _, err := st.UpsertCVE(t.Context(), store.CVE{ID: id, Title: id, Description: "d"}); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

// doc is a minimal CSAF document with one vulnerability.
func doc(id, cve string) string {
	return fmt.Sprintf(`{"document":{"title":"%s","tracking":{"id":"%s","initial_release_date":"2026-12-01T00:00:00Z"}},
		"vulnerabilities":[{"cve":"%s","product_status":{"fixed":["p1"]},"remediations":[{"category":"vendor_fix"}]}]}`, id, id, cve)
}

func newSource(st store.Store, r *sourcetest.Router, p Provider) *Source {
	return &Source{Store: st, Client: &source.HTTPClient{Client: sourcetest.Client(r), Retries: -1}, Now: fetchClock, Workers: 2, Providers: []Provider{p}}
}

func advisoryIDs(t *testing.T, st store.Store, src string) map[string]bool {
	t.Helper()
	rows, err := st.DB.Query(`SELECT advisory_id FROM advisories WHERE source=?`, src)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		out[id] = true
	}
	return out
}

func cursor(t *testing.T, st store.Store, name string) string {
	return source.State(t.Context(), st.DB, "csaf_cursor_"+name)
}

// A ROLIE feed lists entries in any order with "self" links; only entries
// newer than the cursor are read, oldest first.
func TestFetchROLIEFeed(t *testing.T) {
	st := fetchSetup(t, "CVE-2026-1001", "CVE-2026-1002")
	r := &sourcetest.Router{Bodies: map[string]string{
		"https://r.invalid/feed.json": `{"feed":{"entry":[
			{"updated":"2026-12-18T00:00:00Z","link":[{"rel":"alternate","href":"https://r.invalid/ignored.json"},{"rel":"self","href":"https://r.invalid/b.json"}]},
			{"updated":"2026-12-17T00:00:00Z","link":[{"rel":"self","href":"https://r.invalid/a.json"}]},
			{"updated":"2025-01-01T00:00:00Z","link":[{"rel":"self","href":"https://r.invalid/old.json"}]}]}}`,
		"https://r.invalid/a.json": doc("SSA-A", "CVE-2026-1001"),
		"https://r.invalid/b.json": doc("SSA-B", "CVE-2026-1002"),
	}}
	n, err := newSource(st, r, Provider{Name: "rolie", ROLIE: "https://r.invalid/feed.json"}).fetch(t.Context())
	if err != nil || n != 2 {
		t.Fatalf("fetch = %d, %v", n, err)
	}
	if got := advisoryIDs(t, st, "rolie"); !got["SSA-A"] || !got["SSA-B"] || len(got) != 2 {
		t.Errorf("advisories %v", got)
	}
	if c := cursor(t, st, "rolie"); c != "2026-12-18T00:00:00Z" {
		t.Errorf("cursor %q", c)
	}
	for _, u := range r.Seen {
		if u == "https://r.invalid/old.json" || u == "https://r.invalid/ignored.json" {
			t.Errorf("fetched %s", u)
		}
	}
}

// Limit stops a run part way; the cursor stays at the last stored document
// and the next run continues from there.
func TestFetchLimitResumesNextRun(t *testing.T) {
	st := fetchSetup(t, "CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003")
	r := &sourcetest.Router{Bodies: map[string]string{
		"https://d.invalid/changes.csv": `"c.json","2026-12-18T03:00:00Z"
"b.json","2026-12-18T02:00:00Z"
"a.json","2026-12-18T01:00:00Z"
`,
		"https://d.invalid/a.json": doc("A", "CVE-2026-1001"),
		"https://d.invalid/b.json": doc("B", "CVE-2026-1002"),
		"https://d.invalid/c.json": doc("C", "CVE-2026-1003"),
	}}
	s := newSource(st, r, Provider{Name: "lim", Directory: "https://d.invalid/"})
	s.Limit = 2
	if _, err := s.fetch(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := advisoryIDs(t, st, "lim"); len(got) != 2 || got["C"] {
		t.Errorf("first run stored %v, want A and B", got)
	}
	if c := cursor(t, st, "lim"); c != "2026-12-18T02:00:00Z" {
		t.Errorf("cursor after first run %q", c)
	}
	if _, err := s.fetch(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := advisoryIDs(t, st, "lim"); !got["C"] {
		t.Errorf("second run did not read C: %v", got)
	}
	if c := cursor(t, st, "lim"); c != "2026-12-18T03:00:00Z" {
		t.Errorf("cursor after second run %q", c)
	}
}

// A document that fails to download stops the provider: documents after it
// are not stored even if they downloaded in parallel, the cursor stays before
// it, and the run reports a partial failure. The next run retries it.
func TestFetchFailedDocumentHoldsCursor(t *testing.T) {
	st := fetchSetup(t, "CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003")
	r := &sourcetest.Router{Bodies: map[string]string{
		"https://d.invalid/changes.csv": `"c.json","2026-12-18T03:00:00Z"
"b.json","2026-12-18T02:00:00Z"
"a.json","2026-12-18T01:00:00Z"
`,
		"https://d.invalid/a.json": doc("A", "CVE-2026-1001"),
		// b.json is missing (404)
		"https://d.invalid/c.json": doc("C", "CVE-2026-1003"),
	}}
	s := newSource(st, r, Provider{Name: "bad", Directory: "https://d.invalid/"})
	s.Workers = 3 // c.json downloads alongside b.json
	if _, err := s.fetch(t.Context()); err == nil {
		t.Fatal("want a partial error")
	}
	if got := advisoryIDs(t, st, "bad"); len(got) != 1 || !got["A"] {
		t.Errorf("stored %v, want only A", got)
	}
	if c := cursor(t, st, "bad"); c != "2026-12-18T01:00:00Z" {
		t.Errorf("cursor %q, want A's date", c)
	}
	r.Bodies["https://d.invalid/b.json"] = doc("B", "CVE-2026-1002")
	if _, err := s.fetch(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := advisoryIDs(t, st, "bad"); len(got) != 3 {
		t.Errorf("after retry stored %v", got)
	}
}

// PerCVE entries for unknown CVEs are skipped without a download, and the
// cursor still moves past them so they are not listed again.
func TestFetchPerCVESkipsUnknownAndAdvances(t *testing.T) {
	st := fetchSetup(t, "CVE-2026-1001")
	r := &sourcetest.Router{Bodies: map[string]string{
		"https://v.invalid/changes.csv": `"2026/cve-2026-1009.json","2026-12-18T03:00:00Z"
"2026/cve-2026-1001.json","2026-12-18T02:00:00Z"
"2026/cve-2026-1008.json","2026-12-18T01:00:00Z"
`,
		"https://v.invalid/2026/cve-2026-1001.json": doc("V-1001", "CVE-2026-1001"),
	}}
	if _, err := newSource(st, r, Provider{Name: "vex", Directory: "https://v.invalid/", PerCVE: true}).fetch(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := advisoryIDs(t, st, "vex"); len(got) != 1 || !got["V-1001"] {
		t.Errorf("stored %v", got)
	}
	if c := cursor(t, st, "vex"); c != "2026-12-18T03:00:00Z" {
		t.Errorf("cursor %q, want past the skipped trailing entry", c)
	}
	for _, u := range r.Seen {
		if u == "https://v.invalid/2026/cve-2026-1009.json" || u == "https://v.invalid/2026/cve-2026-1008.json" {
			t.Errorf("downloaded skipped entry %s", u)
		}
	}
}
