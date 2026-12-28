package web

import (
	"dune/internal/account"
	"dune/internal/db"
	"dune/internal/store"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDateOnly(t *testing.T) {
	for input, want := range map[string]string{
		"2026-12-19T13:55:21.8864792Z": "2026-12-19",
		"2026-12-19":                   "2026-12-19",
	} {
		if got := dateOnly(input); got != want {
			t.Errorf("dateOnly(%q)=%q, want %q", input, got, want)
		}
	}
}

func TestRoutesEscapeAndHeaders(t *testing.T) {
	d, err := db.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := store.Store{DB: d}
	score := 9.8
	_, err = s.UpsertCVE(t.Context(), store.CVE{ID: "CVE-2025-1234", Title: "<script>alert(1)</script>", Description: "<script>bad()</script>", References: []store.Reference{{URL: "javascript:alert(1)", Tags: []string{"Patch"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.Exec(`INSERT INTO risk(cve_id,is_high_risk,reasons,since) VALUES(?,?,?,?)`, "CVE-2025-1234", 1, `["KEV"]`, "2025-01-01"); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Exec(`UPDATE cves SET cvss_score=? WHERE id=?`, score, "CVE-2025-1234"); err != nil {
		t.Fatal(err)
	}
	h := signedIn(t, Server{Store: s})
	for _, path := range []string{"/", "/high-risk", "/high-risk?badge=kev", "/high-risk?badge=exp", "/high-risk?badge=poc", "/high-risk?badge=patch", "/high-risk?vendor=Acme", "/high-risk?q=script", "/high-risk?since=2025-01-01&until=2025-12-31", "/cves"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
	// A page number past the end goes to the last page, filters kept.
	for from, to := range map[string]string{"/high-risk?page=2": "/high-risk?page=1", "/cves?page=99&q=script": "/cves?page=1&q=script", "/news?page=9": "/news?page=1"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", from, nil))
		if w.Code != 302 || w.Header().Get("Location") != to {
			t.Errorf("%s: %d %q", from, w.Code, w.Header().Get("Location"))
		}
	}
	// Old list URLs redirect to the new pages.
	for from, to := range map[string]string{"/?badge=kev": "/high-risk?badge=kev", "/?all=1&q=x": "/cves?q=x"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", from, nil))
		if w.Code != 301 || w.Header().Get("Location") != to {
			t.Errorf("%s: %d %q", from, w.Code, w.Header().Get("Location"))
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if body := w.Body.String(); !strings.Contains(body, "Overview") || !strings.Contains(body, "CISA KEV Additions") || !strings.Contains(body, "Needs Attention") {
		t.Fatalf("dashboard: %s", body)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/high-risk", nil))
	if body := w.Body.String(); !strings.Contains(body, `<html lang="en" class="dark">`) || !strings.Contains(body, "High-Risk Vulnerabilities") || !strings.Contains(body, "Apply") {
		t.Fatalf("list page is missing English language metadata or UI text: %s", body)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/cve/CVE-2025-1234", nil))
	body := w.Body.String()
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	if strings.Contains(body, "<script>") {
		t.Fatal("unescaped script")
	}
	if strings.Contains(body, `href="javascript:`) {
		t.Fatal("unsafe reference link rendered")
	}
	for _, text := range []string{`<html lang="en" class="dark">`, `aria-label="Breadcrumb"`, `<ol class="timeline">`} {
		if !strings.Contains(body, text) {
			t.Errorf("detail page missing English UI text %q", text)
		}
	}
	for _, path := range []string{"/cve/nope", "/cve/CVE-2025-1", "/cve/CVE-2025-9999"} {
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 404 {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
	for k, v := range map[string]string{"Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin"} {
		if w.Header().Get(k) != v {
			t.Errorf("%s missing", k)
		}
	}
}

func TestStaticStylesheetDefinesDarkTheme(t *testing.T) {
	d, err := db.Open(t.TempDir() + "/theme.db")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	w := httptest.NewRecorder()
	signedIn(t, Server{Store: store.Store{DB: d}}).ServeHTTP(w, httptest.NewRequest("GET", "/static/app.css", nil))
	if w.Code != 200 {
		t.Fatalf("stylesheet status %d", w.Code)
	}
	if got := w.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Errorf("static cache header %q", got)
	}
	css := w.Body.String()
	for _, want := range []string{
		"--bg:",
		"background: var(--bg)",
		"html.dark {",
		"--bg: #12100e",
		"--text: #f2eadd",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("stylesheet missing %q", want)
		}
	}
}

func TestStaticDirectoryAndPageCacheHeaders(t *testing.T) {
	d, err := db.Open(t.TempDir() + "/headers.db")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	h := signedIn(t, Server{Store: store.Store{DB: d}})
	for _, path := range []string{"/static/", "/static/templates/"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 404 {
			t.Errorf("%s: got %d, want 404", path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("list page: cache %q", got)
	}
}

func TestHSTSUsesConfiguredBaseURL(t *testing.T) {
	d, err := db.Open(t.TempDir() + "/hsts.db")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, tc := range []struct {
		base      string
		forwarded bool
	}{{"https://feed.example", true}, {"http://feed.example", false}, {"", false}} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/healthz", nil)
		r.Header.Set("X-Forwarded-Proto", "https")
		signedIn(t, Server{Store: store.Store{DB: d}, BaseURL: tc.base}).ServeHTTP(w, r)
		got := w.Header().Get("Strict-Transport-Security") != ""
		if got != tc.forwarded {
			t.Errorf("base URL %q: HSTS=%v", tc.base, got)
		}
	}
}

func TestDetailReturns500WhenGetCVEFails(t *testing.T) {
	d, err := db.Open(t.TempDir() + "/detail-error.db")
	if err != nil {
		t.Fatal(err)
	}
	accounts, err := db.Open(t.TempDir() + "/accounts.db")
	if err != nil {
		t.Fatal(err)
	}
	defer accounts.Close()
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	signedIn(t, Server{Store: store.Store{DB: d}, Accounts: account.Store{DB: accounts}}).ServeHTTP(w, httptest.NewRequest("GET", "/cve/CVE-2025-1234", nil))
	if w.Code != 500 {
		t.Fatalf("status %d, want 500", w.Code)
	}
}

func TestDetailShowsEPSSExploitsFactsAndReadableTimeline(t *testing.T) {
	d, err := db.Open(t.TempDir() + "/detail.db")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := store.Store{DB: d}
	const id = "CVE-2025-8765"
	if _, err = s.UpsertCVE(t.Context(), store.CVE{ID: id}); err != nil {
		t.Fatal(err)
	}
	_, _ = d.Exec(`INSERT INTO epss(cve_id,score,percentile,date) VALUES(?,?,?,?),(?,?,?,?)`, id, .1, .2, "2025-01-01", id, .62, .91, "2025-01-02")
	_, _ = d.Exec(`INSERT INTO kev(cve_id,date_added,due_date,known_ransomware) VALUES(?,?,?,?)`, id, "2025-01-01", "2025-02-01", "Known")
	_, _ = d.Exec(`INSERT INTO exploits(cve_id,kind,source,url,first_seen) VALUES(?,?,?,?,?),(?,?,?,?,?)`, id, "poc", "github", "https://github.com/owner/repo", "2025-01-01", id, "exp", "bad", "javascript:alert(1)", "2025-01-02")
	_, _ = d.Exec(`INSERT INTO risk(cve_id,is_high_risk,reasons,since) VALUES(?,?,?,?)`, id, 1, `["epss","kev"]`, `2025-01-01`)
	_, _ = d.Exec(`INSERT INTO events(cve_id,type,payload,created_at) VALUES(?,?,?,?)`, id, "epss_jump", `{"score":0.62}`, "2025-01-02")
	w := httptest.NewRecorder()
	signedIn(t, Server{Store: s}).ServeHTTP(w, httptest.NewRequest("GET", "/cve/"+id, nil))
	body := w.Body.String()
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, body)
	}
	for _, want := range []string{"<dt>Added</dt><dd>2025-01-01", "<dt>Due date</dt><dd>2025-02-01", "<dt>Ransomware</dt><dd>Known", "since 2025-01-01", "EPSS jumped to 62.0%", "owner/repo", "2025-01-01"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in %s", want, body)
		}
	}
	if strings.Contains(body, id+" — "+id) {
		t.Fatal("detail title repeats the CVE id")
	}
	if strings.Contains(body, `href="javascript:`) || strings.Contains(body, ` · {"score"`) {
		t.Fatal("unsafe exploit URL or raw event payload rendered")
	}
}

func TestListFiltersByProductAndMinCVSS(t *testing.T) {
	d, err := db.Open(t.TempDir() + "/list.db")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := store.Store{DB: d}
	nine, five := 9.8, 5.0
	for _, c := range []store.CVE{
		{ID: "CVE-2026-0001", Title: "nginx bug", Vendors: []string{"f5"}, Products: []string{"nginx_plus"}, CVSSScore: &nine},
		{ID: "CVE-2026-0002", Title: "nginx minor", Vendors: []string{"f5"}, Products: []string{"nginx_plus"}, CVSSScore: &five},
		{ID: "CVE-2026-0003", Title: "big-ip", Vendors: []string{"f5"}, Products: []string{"big-ip"}, CVSSScore: &nine},
	} {
		if _, err = s.UpsertCVE(t.Context(), c); err != nil {
			t.Fatal(err)
		}
	}
	h := signedIn(t, Server{Store: s})
	get := func(q string) string {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/cves?"+q, nil))
		return w.Body.String()
	}
	body := get("product=nginx_plus")
	if !strings.Contains(body, "CVE-2026-0001") || !strings.Contains(body, "CVE-2026-0002") || strings.Contains(body, "CVE-2026-0003") {
		t.Fatal("product filter")
	}
	body = get("product=nginx_plus&cvss=9")
	if !strings.Contains(body, "CVE-2026-0001") || strings.Contains(body, "CVE-2026-0002") || !strings.Contains(body, `value="9" selected`) {
		t.Fatal("min CVSS filter")
	}
	if !strings.Contains(body, `<a class="af-chip" href="/cves?cvss=9"`) || !strings.Contains(body, `href="/cves?product=nginx_plus"`) {
		t.Fatal("active filter chips must link to the list without that filter")
	}
	if !strings.Contains(body, `href="/subscriptions/new?cvss=9&amp;products=nginx_plus"`) {
		t.Fatal("Create alert must carry the filters")
	}
	if !strings.Contains(get("cvss=100"), "CVE-2026-0002") {
		t.Fatal("unknown CVSS value must be ignored")
	}
}
