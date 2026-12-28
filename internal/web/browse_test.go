package web

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"dune/internal/db"
	"dune/internal/store"
)

const xss = `<script>alert(1)</script>`

// ownScripts matches the page's own static script tags, the only scripts a
// page may carry.
var ownScripts = regexp.MustCompile(`<script src="/static/[a-z]+\.js\?v=[0-9a-f]+" defer></script>`)

// browseFixture: two CVEs with hostile titles, vendor/product/package data,
// a KEV addition and events inside the 7-day window of the fixed clock.
func browseFixture(t *testing.T, base string) Server {
	t.Helper()
	d, err := db.Open(t.TempDir() + "/browse.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	s := store.Store{DB: d}
	ctx := t.Context()
	f := func(v float64) *float64 { return &v }
	for _, c := range []store.CVE{
		{ID: "CVE-2026-1000", Title: "Acme " + xss, Description: xss, Published: "2026-12-15T10:00:00.000", CVSSScore: f(9.8), Vendors: []string{"acme"}, Products: []string{"widget"}},
		{ID: "CVE-2026-2000", Title: "Lib " + xss, Published: "2026-01-10T10:00:00.000", CVSSScore: f(5.0), Vendors: []string{"acme", "other"}, Products: []string{"lib"}},
	} {
		if _, err = s.UpsertCVE(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		`INSERT INTO kev(cve_id,date_added) VALUES('CVE-2026-1000','2026-12-16')`,
		`INSERT INTO affected(cve_id,source,ecosystem,package,introduced,fixed) VALUES('CVE-2026-2000','osv','npm','@scope/lib','0',''),('CVE-2026-2000','osv','Go','github.com/acme/lib','0','1.2.3')`,
		`INSERT INTO epss(cve_id,score,percentile,date) VALUES('CVE-2026-2000',0.02,0.5,'2026-12-10'),('CVE-2026-2000',0.15,0.95,'2026-12-17')`,
		`INSERT INTO events(cve_id,type,payload,created_at) VALUES('CVE-2026-2000','exp_published','{}','2026-12-17T08:00:00Z')`,
		`INSERT INTO events(cve_id,type,payload,created_at) VALUES('CVE-2026-1000','kev_added','{}','2026-12-16T08:00:00Z')`,
	} {
		if _, err = d.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	if _, err = s.RescoreAll(ctx, 100, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	return Server{Store: s, BaseURL: base, Now: func() time.Time { return time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC) }}
}

func checkPage(t *testing.T, s Server, path string, code int, wants ...string) string {
	t.Helper()
	w := get(t, s, path)
	if w.Code != code {
		t.Fatalf("%s: status %d, want %d: %s", path, w.Code, code, w.Body)
	}
	body := w.Body.String()
	if strings.Contains(body, xss) || strings.Contains(ownScripts.ReplaceAllString(body, ""), "<script") {
		t.Fatalf("%s: unescaped script", path)
	}
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("%s: missing %q", path, want)
		}
	}
	// Internal pages carry signed-in state: never cached.
	if cc := w.Header().Get("Cache-Control"); strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") && cc != "no-store" {
		t.Errorf("%s: Cache-Control %q", path, w.Header().Get("Cache-Control"))
	}
	return body
}

func TestBrowsePages(t *testing.T) {
	s := browseFixture(t, "https://vf.example")
	checkPage(t, s, "/vendor/acme", 200, "Vendor: acme", "CVE-2026-1000", "CVE-2026-2000", `href="/vendor/acme/widget"`, "&lt;script&gt;")
	body := checkPage(t, s, "/vendor/acme?sort=date", 200, `class="on" aria-current="page">Newest</a>`)
	if strings.Index(body, "CVE-2026-1000") > strings.Index(body, "CVE-2026-2000") {
		t.Error("sort=date must put the newest first")
	}
	checkPage(t, s, "/vendor/acme/widget", 200, "Product: widget", "CVE-2026-1000")
	if body := checkPage(t, s, "/vendor/acme/widget", 200); strings.Contains(body, "CVE-2026-2000") {
		t.Error("product page lists another product")
	}
	checkPage(t, s, "/package/npm/@scope/lib", 200, "Package: @scope/lib", "CVE-2026-2000")
	checkPage(t, s, "/package/Go/github.com/acme/lib", 200, "CVE-2026-2000")
	for path, loc := range map[string]string{"/vendor/ACME": "/vendor/acme", "/vendor/Acme/Widget": "/vendor/acme/widget", "/package/NPM/@scope/lib": "/package/npm/@scope/lib"} {
		w := get(t, s, path)
		if w.Code != 301 || w.Header().Get("Location") != loc {
			t.Errorf("%s: %d %q", path, w.Code, w.Header().Get("Location"))
		}
	}
	for _, path := range []string{"/vendor/nobody", "/vendor/acme/nothing", "/vendor/%3Cscript%3E", "/vendor/a%2Fb", "/vendor/%2E%2E", "/vendor/" + strings.Repeat("a", 101),
		"/package/npm/nothing", "/package/npm/a/%2E%2E/b", "/package/npm/%3Cx%3E", "/package/bad%20eco%21%3F/x", "/vendor/acme/widget/extra"} {
		checkPage(t, s, path, 404)
	}
	// The mux cleans dot segments with a redirect before any handler runs.
	if w := get(t, s, "/vendor/../cve"); w.Code == 200 {
		t.Error("dot segments must not be served")
	}
}

func TestDetailLinksAndScore(t *testing.T) {
	s := browseFixture(t, "")
	checkPage(t, s, "/cve/CVE-2026-1000", 200, `<a class="tag" href="/vendor/acme">acme</a>`, `<a class="tag subtle" href="/vendor/acme/widget">widget</a>`, `<span class="score-num">65</span>`, "Listed in CISA KEV", "CVSS 9.8")
	// Two vendors: products are not linked (pairing unknown); packages are.
	body := checkPage(t, s, "/cve/CVE-2026-2000", 200, `<a class="tag" href="/vendor/other">other</a>`, `<a href="/package/npm/@scope/lib">@scope/lib</a>`, `<a href="/package/Go/github.com/acme/lib">`)
	if strings.Contains(body, `href="/vendor/acme/lib"`) {
		t.Error("product of a multi-vendor CVE must not be linked")
	}
}

func TestListScoreColumnSortAndSearch(t *testing.T) {
	s := browseFixture(t, "")
	body := checkPage(t, s, "/cves?sort=score", 200, `scope="col">Score</th>`, "Search syntax", `<option value="score" selected>`)
	if strings.Index(body, "CVE-2026-1000") > strings.Index(body, "CVE-2026-2000") {
		t.Error("sort=score must put the highest score first")
	}
	body = checkPage(t, s, "/cves?q=vendor:acme+cvss:%3E%3D9", 200, "<strong>1</strong> record ")
	if !strings.Contains(body, "CVE-2026-1000") {
		t.Error("structured search lost its match")
	}
	checkPage(t, s, "/cves?q=%22unterminated+vendor:%3Cscript%3E+cvss:%3E%3D99", 200, "<strong>0</strong> records")
	// Package search through the structured syntax.
	body = checkPage(t, s, "/cves?sort=score&q=package:npm/@scope/lib", 200, "<strong>1</strong> record ")
	if !strings.Contains(body, "CVE-2026-2000") || strings.Contains(body, "CVE-2026-1000") {
		t.Error("package search")
	}
}

func TestTrending(t *testing.T) {
	s := browseFixture(t, "")
	body := checkPage(t, s, "/trending", 200, "Needs Attention", "Added to CISA KEV 2026-12-16", "New public exploit 2026-12-17", "EPSS crossed 10% on 2026-12-17", `class="on" aria-current="page">7 days</a>`)
	if !strings.Contains(body, "CVE-2026-1000") || !strings.Contains(body, "CVE-2026-2000") {
		t.Error("trending lists missing CVEs")
	}
	checkPage(t, s, "/trending?window=365", 200, `class="on" aria-current="page">1 year</a>`)
	checkPage(t, s, "/trending?window=5", 404)
	checkPage(t, s, "/trending?window=%3Cscript%3E", 404)
	// CVE-2026-2000 was published long ago; in a 7-day window it is only
	// trending because of its new exploit event (checked in body above).
}

func TestArchive(t *testing.T) {
	s := browseFixture(t, "https://vf.example")
	checkPage(t, s, "/archive", 200, `href="/archive/2026-12-17"`, `href="/archive/2026-12-15"`)
	checkPage(t, s, "/archive/2026-12-15", 200, "CVE-2026-1000", `Published CVEs <span class="count">1</span>`, `href="/archive/2026-12-14"`, `href="/archive/2026-12-16"`)
	checkPage(t, s, "/archive/2026-12-17", 200, "CVE-2026-2000", "Public exploit published", "No vulnerabilities match.")
	if body := checkPage(t, s, "/archive/2026-12-19", 200); strings.Contains(body, "next day") {
		t.Error("today must not link to tomorrow")
	}
	for _, path := range []string{"/archive/2026-13-01", "/archive/2026-02-30", "/archive/1990-01-01", "/archive/2030-01-01", "/archive/x", "/archive/2026-1-1", "/archive/..%2F..%2Fetc"} {
		checkPage(t, s, path, 404)
	}
}

func TestArchiveHidesBulkPatchEvents(t *testing.T) {
	s := browseFixture(t, "https://vf.example")
	if _, err := s.Store.DB.Exec(`INSERT INTO events(cve_id,type,payload,created_at) VALUES('CVE-2026-1000','patch_available','{}','2026-12-17T09:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	body := checkPage(t, s, "/archive/2026-12-17", 200, "2 changes recorded", "Public exploit published", "“Patch available” change is hidden", `href="/archive/2026-12-17?type=patch_available#changes"`)
	if strings.Contains(body, "Patch reference added") {
		t.Error("patch events must be hidden by default")
	}
	body = checkPage(t, s, "/archive/2026-12-17?type=patch_available", 200, "Patch reference added")
	if strings.Contains(body, "Public exploit published</strong>") {
		t.Error("type filter must show only that type")
	}
	checkPage(t, s, "/archive/2026-12-17?type=all", 200, "Patch reference added", "Public exploit published")
	checkPage(t, s, "/archive/2026-12-17?type=%3Cx%3E", 200, "Public exploit published")
}
