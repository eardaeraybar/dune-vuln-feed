package nvd

import (
	"context"
	"database/sql"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dune/internal/db"
	"dune/internal/source"
	"dune/internal/store"
)

const emptyPage = `{"totalResults":0,"vulnerabilities":[]}`

func pendingSource(t *testing.T, handler func(*http.Request) (int, string)) (*Source, *sql.DB, *[]time.Duration) {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "nvd.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	waits := &[]time.Duration{}
	now := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)
	s := &Source{
		Store: store.Store{DB: d}, BaseURL: "https://nvd.invalid/cves/2.0", Now: func() time.Time { return now },
		RequestsPerWindow: 1000, WindowDuration: time.Second,
		Wait: func(_ context.Context, w time.Duration) error { *waits = append(*waits, w); return nil },
	}
	s.Client = &source.HTTPClient{Retries: -1, Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		code, body := handler(req)
		return &http.Response{StatusCode: code, Status: http.StatusText(code), Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})}}
	return s, d, waits
}

func addStub(t *testing.T, d *sql.DB, id string) {
	t.Helper()
	if err := (store.Store{DB: d}).EnsureCVE(context.Background(), nil, id, ""); err != nil {
		t.Fatal(err)
	}
}

func pagePayload(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "nvd", "page.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func needsNVD(t *testing.T, d *sql.DB, id string) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT needs_nvd FROM cves WHERE id=?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func lastRunStatus(t *testing.T, d *sql.DB) string {
	t.Helper()
	var status string
	if err := d.QueryRow(`SELECT status FROM source_runs WHERE source='nvd' ORDER BY id DESC LIMIT 1`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	return status
}

func TestPendingLookupBacksOffOn429ThenSucceeds(t *testing.T) {
	payload := pagePayload(t)
	lookups := 0
	s, d, waits := pendingSource(t, func(r *http.Request) (int, string) {
		if r.URL.Query().Get("cveId") == "" {
			return 200, emptyPage
		}
		lookups++
		if lookups == 1 {
			return http.StatusTooManyRequests, ""
		}
		return 200, payload
	})
	addStub(t, d, "CVE-2025-1234")
	if err := s.Fetch(context.Background(), time.Date(2025, 1, 31, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if needsNVD(t, d, "CVE-2025-1234") != 0 {
		t.Fatal("needs_nvd not cleared after successful lookup")
	}
	backoffs := 0
	for _, w := range *waits {
		if w == 30*time.Second {
			backoffs++
		}
	}
	if lookups != 2 || backoffs != 1 {
		t.Fatalf("lookups=%d waits=%v", lookups, *waits)
	}
	if st := lastRunStatus(t, d); st != "success" {
		t.Fatalf("status=%s", st)
	}
}

func TestPendingLookupFailureContinuesAndIsPartial(t *testing.T) {
	payload := pagePayload(t)
	s, d, _ := pendingSource(t, func(r *http.Request) (int, string) {
		switch r.URL.Query().Get("cveId") {
		case "":
			return 200, emptyPage
		case "CVE-2025-0001":
			return http.StatusInternalServerError, ""
		default:
			return 200, payload
		}
	})
	addStub(t, d, "CVE-2025-0001")
	addStub(t, d, "CVE-2025-1234")
	err := s.Fetch(context.Background(), time.Date(2025, 1, 31, 0, 0, 0, 0, time.UTC))
	if err == nil {
		t.Fatal("expected a partial-run error")
	}
	if needsNVD(t, d, "CVE-2025-0001") != 1 || needsNVD(t, d, "CVE-2025-1234") != 0 {
		t.Fatal("failed lookup must stay flagged and the next id must still be processed")
	}
	if st := lastRunStatus(t, d); st != "partial" {
		t.Fatalf("status=%s", st)
	}
}

func TestPendingLookupRespectsLimit(t *testing.T) {
	lookups := 0
	s, d, _ := pendingSource(t, func(r *http.Request) (int, string) {
		if r.URL.Query().Get("cveId") != "" {
			lookups++
		}
		return 200, emptyPage
	})
	s.LookupLimit = 2
	for _, id := range []string{"CVE-2025-0001", "CVE-2025-0002", "CVE-2025-0003"} {
		addStub(t, d, id)
	}
	if err := s.Fetch(context.Background(), time.Date(2025, 1, 31, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if lookups != 2 {
		t.Fatalf("lookups=%d, want 2", lookups)
	}
}

func TestWindowUpsertClearsStubFlag(t *testing.T) {
	payload := pagePayload(t)
	s, d, _ := pendingSource(t, func(r *http.Request) (int, string) {
		if r.URL.Query().Get("cveId") != "" {
			t.Errorf("unexpected id lookup %s", r.URL.Query().Get("cveId"))
			return 200, emptyPage
		}
		if r.URL.Query().Get("startIndex") == "0" {
			return 200, payload
		}
		return 200, emptyPage
	})
	addStub(t, d, "CVE-2025-1234")
	if err := s.Fetch(context.Background(), time.Date(2025, 1, 31, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if needsNVD(t, d, "CVE-2025-1234") != 0 {
		t.Fatal("window upsert must clear needs_nvd")
	}
}

// A CVE NVD does not have yet is not asked again on every run, and the next
// run moves on to CVEs not asked yet (seen live: the same 393 CVEs re-asked
// hourly, about 80 minutes per run, zero records).
func TestPendingLookupSkipsRecentlyCheckedAndRotates(t *testing.T) {
	var asked []string
	s, d, _ := pendingSource(t, func(r *http.Request) (int, string) {
		if id := r.URL.Query().Get("cveId"); id != "" {
			asked = append(asked, id)
		}
		return 200, emptyPage
	})
	now := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	s.LookupLimit = 2
	for _, id := range []string{"CVE-2025-0001", "CVE-2025-0002", "CVE-2025-0003"} {
		addStub(t, d, id)
	}
	fetch := func() []string {
		asked = nil
		if err := s.Fetch(context.Background(), now.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		return asked
	}
	if got := fetch(); len(got) != 2 || got[0] != "CVE-2025-0001" || got[1] != "CVE-2025-0002" {
		t.Fatalf("first run asked %v", got)
	}
	now = now.Add(time.Hour)
	if got := fetch(); len(got) != 1 || got[0] != "CVE-2025-0003" {
		t.Fatalf("second run must ask only the unasked CVE, asked %v", got)
	}
	now = now.Add(30 * time.Minute)
	if got := fetch(); len(got) != 0 {
		t.Fatalf("recently checked CVEs re-asked: %v", got)
	}
	now = now.Add(RecheckAfter)
	if got := fetch(); len(got) != 2 || got[0] != "CVE-2025-0001" {
		t.Fatalf("after RecheckAfter the oldest-checked come back first, asked %v", got)
	}
	if needsNVD(t, d, "CVE-2025-0001") != 1 {
		t.Fatal("needs_nvd must stay set until NVD has the CVE")
	}
}
