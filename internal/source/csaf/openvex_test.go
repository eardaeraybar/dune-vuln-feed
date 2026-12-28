package csaf

import (
	"archive/tar"
	"bytes"
	"testing"

	"github.com/ulikunitz/xz"

	"dune/internal/source/sourcetest"
	"dune/internal/store"
)

const vexDoc = `{"@context":"https://openvex.dev/ns/v0.2.0","timestamp":"2026-12-21T21:37:49Z","statements":[
	{"vulnerability":{"name":"CVE-2026-1001"},"timestamp":"2026-12-02T00:00:00Z","status":"fixed","products":[
		{"@id":"pkg:deb/ubuntu/openssh@1:8.9p1?arch=source&distro=jammy"},{"@id":"pkg:deb/ubuntu/openssh-client@1:8.9p1?arch=amd64&distro=jammy"}]},
	{"vulnerability":{"name":"CVE-2026-1001"},"timestamp":"2026-12-01T00:00:00Z","status":"affected","status_notes":"Ubuntu Security Team classified this CVE as of High priority.","products":[
		{"@id":"pkg:deb/ubuntu/openssh@1?arch=source&distro=noble"},{"@id":"pkg:deb/ubuntu/openssh@1?arch=source&distro=bionic"}]},
	{"vulnerability":{"name":"CVE-2026-1001"},"status":"not_affected","products":[{"@id":"pkg:deb/ubuntu/openssh-doc@1?arch=all&distro=jammy"}]}]}`

func vexArchive(t *testing.T, files map[string]string) string {
	t.Helper()
	var b bytes.Buffer
	x, err := xz.NewWriter(&b)
	if err != nil {
		t.Fatal(err)
	}
	w := tar.NewWriter(x)
	for name, body := range files {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := x.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestOpenVEXArchive(t *testing.T) {
	const u = "https://u.invalid/vex-all.tar.xz"
	st := fetchSetup(t, "CVE-2026-1001", "CVE-2026-1003")
	r := &sourcetest.Router{Bodies: map[string]string{u: vexArchive(t, map[string]string{
		"vex/cve/2026/CVE-2026-1001.json": vexDoc,
		"vex/cve/2026/CVE-2026-1002.json": vexDoc,              // not tracked
		"vex/cve/2026/CVE-2026-1003.json": `{"statements":[]}`, // says nothing
		"vex/usn/USN-1-1.json":            `not read`,
	})}}
	s := newSource(st, r, Provider{Name: "ubuntu-vex", Archive: u, Page: "https://ubuntu.com/security/%s"})
	if n, err := s.fetch(t.Context()); err != nil || n != 1 {
		t.Fatalf("fetch = %d, %v", n, err)
	}
	var a store.Advisory
	if err := st.DB.QueryRow(`SELECT advisory_id,cve_id,url,title,published,status FROM advisories WHERE source='ubuntu-vex'`).Scan(&a.ID, &a.CVEID, &a.URL, &a.Title, &a.Published, &a.Status); err != nil {
		t.Fatal(err)
	}
	want := store.Advisory{ID: "CVE-2026-1001", CVEID: "CVE-2026-1001", URL: "https://ubuntu.com/security/CVE-2026-1001", Title: "High priority", Published: "2026-12-01T00:00:00Z", Status: "affected 2 · fixed 1"}
	if a != want {
		t.Errorf("advisory %+v, want %+v", a, want)
	}
	// An unchanged document is not a change.
	if n, err := s.fetch(t.Context()); err != nil || n != 0 {
		t.Errorf("second fetch = %d, %v", n, err)
	}
	var cached int
	if err := st.DB.QueryRow(`SELECT count(*) FROM http_cache WHERE url=?`, u).Scan(&cached); err != nil || cached != 1 {
		t.Errorf("validators saved = %d, %v", cached, err)
	}
	if done, err := Rewind(t.Context(), st.DB, s.Providers, nil); err != nil || len(done) != 1 {
		t.Errorf("rewind = %v, %v", done, err)
	}
	if err := st.DB.QueryRow(`SELECT count(*) FROM http_cache WHERE url=?`, u).Scan(&cached); err != nil || cached != 0 {
		t.Errorf("validators after rewind = %d, %v", cached, err)
	}
}

// A damaged archive stores nothing and keeps no validators, so it is retried.
func TestOpenVEXArchiveDamaged(t *testing.T) {
	const u = "https://u.invalid/vex-all.tar.xz"
	whole := vexArchive(t, map[string]string{"vex/cve/2026/CVE-2026-1001.json": vexDoc})
	for name, body := range map[string]string{
		"truncated": whole[:len(whole)/2],
		"bad json":  vexArchive(t, map[string]string{"vex/cve/2026/CVE-2026-1001.json": `{"statements":`}),
		"no docs":   vexArchive(t, map[string]string{"other/readme.txt": "x"}),
	} {
		t.Run(name, func(t *testing.T) {
			st := fetchSetup(t, "CVE-2026-1001")
			r := &sourcetest.Router{Bodies: map[string]string{u: body}}
			if _, err := newSource(st, r, Provider{Name: "ubuntu-vex", Archive: u, Page: "%s"}).fetch(t.Context()); err == nil {
				t.Error("no error")
			}
			var n int
			if err := st.DB.QueryRow(`SELECT (SELECT count(*) FROM advisories)+(SELECT count(*) FROM http_cache)`).Scan(&n); err != nil || n != 0 {
				t.Errorf("rows = %d, %v", n, err)
			}
		})
	}
}
