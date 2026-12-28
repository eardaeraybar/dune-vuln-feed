package kev

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dune/internal/db"
	"dune/internal/source"
	"dune/internal/source/sourcetest"
	"dune/internal/store"
)

func TestFetchFixtureIdempotent(t *testing.T) {
	fixture, err := os.ReadFile("../../../testdata/kev.json")
	if err != nil {
		t.Fatal(err)
	}
	transport := &sourcetest.Response{Body: string(fixture), Header: http.Header{"Etag": []string{"fixture-etag"}}}
	d, err := db.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := &Source{Store: store.Store{DB: d}, BaseURL: "https://fixture.invalid/kev", Client: &source.HTTPClient{Client: &http.Client{Transport: transport}}, Now: func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }}
	if err = s.Fetch(context.Background(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err = s.Fetch(context.Background(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if len(transport.Requests) != 2 || transport.Requests[1].Header.Get("If-None-Match") != "fixture-etag" {
		t.Fatal("conditional validator was not sent")
	}
	var n int
	if err = d.QueryRow(`SELECT count(*) FROM kev WHERE cve_id='CVE-2024-0001'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("kev rows=%d err=%v", n, err)
	}
}

func TestKEVPreservesNVDFields(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	st := store.Store{DB: d}
	_, err = st.UpsertCVE(context.Background(), store.CVE{ID: "CVE-2024-0001", Title: "NVD title", Description: "description", Vendors: []string{"vendor"}})
	if err != nil {
		t.Fatal(err)
	}
	tr := &sourcetest.Response{Body: "{\"vulnerabilities\":[{\"cveID\":\"CVE-2024-0001\",\"vulnerabilityName\":\"KEV stub\"}]}"}
	s := &Source{Store: st, BaseURL: "https://fixture.invalid/kev", Client: &source.HTTPClient{Client: &http.Client{Transport: tr}}}
	if err = s.Fetch(context.Background(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetCVE(context.Background(), "CVE-2024-0001")
	if err != nil || got.Title != "NVD title" || got.Description != "description" || len(got.Vendors) != 1 {
		t.Fatalf("CVE overwritten: %+v, %v", got, err)
	}
}
