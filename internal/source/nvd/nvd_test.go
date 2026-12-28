package nvd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dune/internal/db"
	"dune/internal/source"
	"dune/internal/source/sourcetest"
	"dune/internal/store"
)

func TestMapNVDFieldsAndCVSSPreference(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "nvd", "page.json"))
	if err != nil {
		t.Fatal(err)
	}
	var p response
	if err = json.Unmarshal(data, &p); err != nil {
		t.Fatal(err)
	}
	c, ok := Map(p.Vulnerabilities[0].CVE)
	if !ok {
		t.Fatal("mapping rejected CVE")
	}
	if c.Title != "Example flaw" || c.CVSSVersion != "4.0" || c.CVSSScore == nil || *c.CVSSScore != 9.1 || c.CVSSVector != "CVSS:4.0/X" {
		t.Fatalf("mapping=%+v", c)
	}
	if len(c.CWE) != 1 || c.CWE[0] != "CWE-79" || len(c.Vendors) != 1 || c.Vendors[0] != "acme" || len(c.Products) != 1 || c.Products[0] != "widget" || len(c.References) != 1 || c.References[0].Tags[0] != "Patch" {
		t.Fatalf("mapping fields=%+v", c)
	}
}

func TestSplitWindowsAt120Days(t *testing.T) {
	start := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(250 * 24 * time.Hour)
	ws, err := SplitWindows(start, end)
	if err != nil {
		t.Fatal(err)
	}
	if len(ws) != 3 {
		t.Fatalf("windows=%d", len(ws))
	}
	for i, w := range ws {
		if w.End.Sub(w.Start) > 120*24*time.Hour {
			t.Fatalf("window %d too long: %s", i, w.End.Sub(w.Start))
		}
		if i > 0 && !ws[i-1].End.Add(time.Nanosecond).Equal(w.Start) {
			t.Fatalf("gap/overlap: %+v", ws)
		}
	}
}

func TestFetchPaginatesHeadersAndRateWait(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "nvd", "page.json"))
	if err != nil {
		t.Fatal(err)
	}
	first := strings.Replace(string(data), `"totalResults":2`, `"totalResults":3`, 1)
	second := `{"totalResults":2,"vulnerabilities":[]}`
	tr := &sourcetest.Response{StatusCode: 200, Body: first}
	// Return an empty page after the first response, allowing page completion with a small page size.
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if len(tr.Requests) > 0 {
			tr.Body = second
		}
		return tr.RoundTrip(req)
	})
	d, err := db.Open(filepath.Join(t.TempDir(), "nvd.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	waits := 0
	now := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)
	s := &Source{Store: store.Store{DB: d}, BaseURL: "https://nvd.invalid/cves/2.0", APIKey: "test-key", PageSize: 1, Now: func() time.Time { return now }, RequestsPerWindow: 1, WindowDuration: 30 * time.Second, Wait: func(_ context.Context, d time.Duration) error {
		waits++
		if d != 30*time.Second {
			t.Fatalf("wait=%s", d)
		}
		return nil
	}}
	s.Client = &source.HTTPClient{Client: &http.Client{Transport: transport}}
	if err = s.Fetch(context.Background(), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Two window pages; NVD-written CVEs must not be queued for id lookups.
	if len(tr.Requests) != 2 || waits != 1 {
		t.Fatalf("requests=%d waits=%d", len(tr.Requests), waits)
	}
	for i, r := range tr.Requests[:2] {
		if r.Header.Get("apiKey") != "test-key" {
			t.Fatalf("request %d missing apiKey", i)
		}
		q, _ := url.ParseQuery(r.URL.RawQuery)
		if q.Get("startIndex") != []string{"0", "2"}[i] {
			t.Fatalf("startIndex=%s", q.Get("startIndex"))
		}
		if q.Get("lastModStartDate") == "" || q.Get("lastModEndDate") == "" {
			t.Fatalf("missing date window: %s", r.URL)
		}
	}
	got, err := s.Store.GetCVE(context.Background(), "CVE-2025-1234")
	if err != nil || got.Title != "Example flaw" {
		t.Fatalf("stored=%+v err=%v", got, err)
	}
	var pending int
	if err = d.QueryRow(`SELECT count(*) FROM cves WHERE needs_nvd=1`).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("needs_nvd pending=%d err=%v", pending, err)
	}
}

func TestFetchRetriesForbiddenWithExponentialBackoff(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "nvd.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	statuses := []int{403, 403, 200}
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		status := statuses[0]
		statuses = statuses[1:]
		body := "{}"
		return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})
	var waits []time.Duration
	now := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)
	s := &Source{Store: store.Store{DB: d}, BaseURL: "https://nvd.invalid/cves/2.0", RequestsPerWindow: 100, Now: func() time.Time { return now }, Wait: func(_ context.Context, delay time.Duration) error { waits = append(waits, delay); return nil }}
	s.Client = &source.HTTPClient{Client: &http.Client{Transport: transport}}
	if err = s.Fetch(context.Background(), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(waits) != 2 || waits[0] != 30*time.Second || waits[1] != 60*time.Second {
		t.Fatalf("waits=%v", waits)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCPEPartsUnescape(t *testing.T) {
	got := cpeParts(`cpe:2.3:a:cisco:dna_spaces\:_connector:1.0:*:*:*:*:*:*:*`)
	if got[3] != "cisco" || got[4] != "dna_spaces:_connector" || got[5] != "1.0" {
		t.Fatalf("parts=%q", got)
	}
	if got = cpeParts(`cpe:2.3:a:siemens:logo\!_soft_comfort:-:*`); got[4] != "logo!_soft_comfort" {
		t.Fatalf("parts=%q", got)
	}
}
