package poc

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"dune/internal/db"
	"dune/internal/source"
	"dune/internal/store"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestFetchLocalFixture(t *testing.T) {
	d, e := db.Open(filepath.Join(t.TempDir(), "t.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	st := store.Store{DB: d}
	ctx := context.Background()
	id := "CVE-2025-0003"
	if _, e = st.UpsertCVE(ctx, store.CVE{ID: id}); e != nil {
		t.Fatal(e)
	}
	s := Source{Store: st, LocalDir: filepath.Join("..", "..", "..", "testdata", "poc")}
	if e = s.Fetch(ctx, time.Time{}); e != nil {
		t.Fatal(e)
	}
	var n int
	if e = d.QueryRow("SELECT count(*) FROM exploits WHERE cve_id=? AND kind='poc' AND source='github'", id).Scan(&n); e != nil || n != 1 {
		t.Fatalf("count=%d err=%v", n, e)
	}
	if e = s.Fetch(ctx, time.Time{}); e != nil {
		t.Fatal(e)
	}
	if e = d.QueryRow("SELECT count(*) FROM exploits").Scan(&n); e != nil || n != 1 {
		t.Fatalf("not idempotent count=%d err=%v", n, e)
	}
}

func TestArchiveSkipsMalformedEntryAndRecordsSuccess(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "t.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	st := store.Store{DB: d}
	ctx := context.Background()
	validID, badID := "CVE-2025-0003", "CVE-2025-0004"
	for _, id := range []string{validID, badID} {
		if _, err = st.UpsertCVE(ctx, store.CVE{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, entry := range []struct{ name, body string }{{"repo/2025/" + validID + ".json", `[{"html_url":"https://github.com/example/poc"}]`}, {"repo/2025/" + badID + ".json", "{"}} {
		if err = tw.WriteHeader(&tar.Header{Name: entry.name, Mode: 0600, Size: int64(len(entry.body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err = tw.Write([]byte(entry.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err = tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	tr := &source.HTTPClient{Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Status: "200 OK", Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(buf.Bytes())), Request: req}, nil
	})}}
	s := Source{Store: st, BaseURL: "https://poc.invalid/archive", Client: tr}
	if err = s.Fetch(ctx, time.Time{}); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = d.QueryRow("SELECT count(*) FROM exploits WHERE kind='poc'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("exploits=%d err=%v", count, err)
	}
	var status string
	if err = d.QueryRow("SELECT status FROM source_runs WHERE source='poc' ORDER BY id DESC LIMIT 1").Scan(&status); err != nil || status != "success" {
		t.Fatalf("status=%q err=%v", status, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Rows stored before grading are graded on the next scan even when the
// archive is unchanged; rows no longer in the archive are graded by name.
func TestUngradedRowsAreRegraded(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "t.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	st := store.Store{DB: d}
	ctx := context.Background()
	for _, id := range []string{"CVE-2025-0003", "CVE-2025-0005"} {
		if _, err = st.UpsertCVE(ctx, store.CVE{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	u := "https://poc.invalid/archive"
	for _, q := range []string{
		`INSERT INTO exploits(cve_id,kind,source,url,first_seen) VALUES('CVE-2025-0003','poc','github','https://github.com/a/CVE-2025-0003','2024-01-01T00:00:00Z')`,
		`INSERT INTO exploits(cve_id,kind,source,url,first_seen) VALUES('CVE-2025-0005','poc','github','https://github.com/b/CVE-2025-0005-scanner','2024-01-01T00:00:00Z')`,
		`INSERT INTO http_cache(url,etag) VALUES('` + u + `','"v1"')`,
	} {
		if _, err = d.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	body := `[{"html_url":"https://github.com/a/CVE-2025-0003","description":"Exploit for CVE-2025-0003"}]`
	tw.WriteHeader(&tar.Header{Name: "repo/2025/CVE-2025-0003.json", Mode: 0600, Size: int64(len(body)), Typeflag: tar.TypeReg})
	tw.Write([]byte(body))
	tw.Close()
	zw.Close()
	var conditional []string
	tr := &source.HTTPClient{Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		conditional = append(conditional, req.Header.Get("If-None-Match"))
		if req.Header.Get("If-None-Match") == `"v1"` {
			return &http.Response{StatusCode: 304, Status: "304 Not Modified", Header: make(http.Header), Body: http.NoBody, Request: req}, nil
		}
		h := http.Header{"Etag": {`"v1"`}}
		return &http.Response{StatusCode: 200, Status: "200 OK", Header: h, Body: io.NopCloser(bytes.NewReader(buf.Bytes())), Request: req}, nil
	})}}
	s := Source{Store: st, BaseURL: u, Client: tr}
	if err = s.Fetch(ctx, time.Time{}); err != nil {
		t.Fatal(err)
	}
	grades := map[string]string{}
	rows, err := d.Query(`SELECT cve_id,kind||'/'||grade FROM exploits`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id, g string
		rows.Scan(&id, &g)
		grades[id] = g
	}
	rows.Close()
	if grades["CVE-2025-0003"] != "poc/exploit" || grades["CVE-2025-0005"] != "ref/" {
		t.Fatalf("grades = %v", grades)
	}
	if err = s.Fetch(ctx, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if len(conditional) != 2 || conditional[0] != "" || conditional[1] != `"v1"` {
		t.Fatalf("If-None-Match per request = %q (first must be unconditional, second conditional)", conditional)
	}
}
