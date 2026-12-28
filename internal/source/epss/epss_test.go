package epss

import (
	"bytes"
	"compress/gzip"
	"context"
	"dune/internal/db"
	"dune/internal/source"
	"dune/internal/source/sourcetest"
	"dune/internal/store"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFetchStoresKnownAndHighRiskStub(t *testing.T) {
	d, e := db.Open(filepath.Join(t.TempDir(), "t.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	st := store.Store{DB: d}
	ctx := context.Background()
	if _, e = st.UpsertCVE(ctx, store.CVE{ID: "CVE-2025-0001"}); e != nil {
		t.Fatal(e)
	}
	f, e := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "epss", "scores.csv"))
	if e != nil {
		t.Fatal(e)
	}
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	z.Write(f)
	z.Close()
	rt := &sourcetest.Response{Body: b.String()} // gzip fixture is supplied through the fake transport below.
	rt.Body = string(b.Bytes())
	s := Source{Store: st, URL: "https://fixture.invalid/epss.gz", Client: &source.HTTPClient{Client: &http.Client{Transport: rt}}}
	if e = s.Fetch(ctx, time.Time{}); e != nil {
		t.Fatal(e)
	}
	var n int
	if e = d.QueryRow("SELECT count(*) FROM epss").Scan(&n); e != nil || n != 2 {
		t.Fatalf("rows=%d err=%v", n, e)
	}
	var scoreDate string
	if e = d.QueryRow("SELECT date FROM epss WHERE cve_id='CVE-2025-0001'").Scan(&scoreDate); e != nil || scoreDate != "2026-12-19" {
		t.Fatalf("score date=%q err=%v", scoreDate, e)
	}
	var title string
	var pending int
	if e = d.QueryRow("SELECT title,needs_nvd FROM cves WHERE id='CVE-2025-0002'").Scan(&title, &pending); e != nil || title != "CVE-2025-0002" || pending != 1 {
		t.Fatalf("stub=%q err=%v", title, e)
	}
}

func TestFetchSkipsUnknownLowScoreWithoutEndingTransaction(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "t.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	st := store.Store{DB: d}
	ctx := context.Background()
	for _, id := range []string{"CVE-2025-0001", "CVE-2025-0002"} {
		if _, err := st.UpsertCVE(ctx, store.CVE{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	data := "cve,epss,percentile\nCVE-2025-9999,0.01,0.1\nCVE-2025-0001,0.02,0.2\nCVE-2025-0002,0.03,0.3\n"
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	if _, err := zw.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	transport := &sourcetest.Response{Body: string(compressed.Bytes())}
	s := Source{Store: st, URL: "https://fixture.invalid/epss.gz", Client: &source.HTTPClient{Client: &http.Client{Transport: transport}}}
	if err := s.Fetch(ctx, time.Time{}); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	var count int
	if err := d.QueryRow("SELECT count(*) FROM epss").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("stored EPSS rows=%d, want 2", count)
	}
}

// A 304 from the conditional GET means the daily file is unchanged: the run
// succeeds with nothing written instead of counting as a failure.
func TestFetchNotModifiedIsSuccess(t *testing.T) {
	d, e := db.Open(filepath.Join(t.TempDir(), "t.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	rt := &sourcetest.Response{StatusCode: http.StatusNotModified}
	s := Source{Store: store.Store{DB: d}, URL: "https://fixture.invalid/epss.gz", Client: &source.HTTPClient{Client: &http.Client{Transport: rt}}}
	if e = s.Fetch(context.Background(), time.Time{}); e != nil {
		t.Fatalf("304 should not be an error: %v", e)
	}
	var status string
	if e = d.QueryRow("SELECT status FROM source_runs WHERE source='epss'").Scan(&status); e != nil || status != "success" {
		t.Fatalf("status=%q err=%v", status, e)
	}
}
