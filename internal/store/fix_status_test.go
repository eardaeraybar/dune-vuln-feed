package store

import (
	"context"
	"path/filepath"
	"testing"

	"dune/internal/db"
)

func emptyStore(t *testing.T) Store {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "f.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return Store{DB: d}
}

// Missing fix evidence is "unknown" and scores nothing; only a vendor saying
// there is no fix scores the 5 "No fix yet" points.
func TestFixStatusThreeStates(t *testing.T) {
	s := emptyStore(t)
	ctx := context.Background()
	for _, c := range []CVE{
		{ID: "CVE-2026-0201"}, // nothing known
		{ID: "CVE-2026-0202", References: []Reference{{URL: "https://url.sap/sapsecuritypatchday", Tags: []string{"Vendor Advisory"}}}},
		{ID: "CVE-2026-0203"}, // CSAF: vendor fix
		{ID: "CVE-2026-0204"}, // CSAF: none_available
		{ID: "CVE-2026-0205", References: []Reference{{URL: "https://git.example/commit", Tags: []string{"Patch"}}}},
		{ID: "CVE-2026-0206"}, // distro VEX: will not fix its package
	} {
		if _, err := s.UpsertCVE(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		`INSERT INTO advisories(source,advisory_id,cve_id,url,title,published,status,first_seen) VALUES('bsi','A1','CVE-2026-0203','','','','affected 2 · vendor fix','x')`,
		`INSERT INTO advisories(source,advisory_id,cve_id,url,title,published,status,first_seen) VALUES('ncsc-nl','A2','CVE-2026-0204','','','','affected 1 · no fix','x')`,
		`INSERT INTO advisories(source,advisory_id,cve_id,url,title,published,status,first_seen) VALUES('redhat-vex','A3','CVE-2026-0206','','','','affected 1 · no fix','x'),('suse-vex','A4','CVE-2026-0206','','','','no fix','x')`,
	} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	for id, want := range map[string]struct {
		points int
		why    string
	}{
		"CVE-2026-0201": {0, "Fix status unknown"},
		"CVE-2026-0202": {0, "Vendor advisory published; fix likely"},
		"CVE-2026-0203": {0, "A patch or fixed version is known"},
		"CVE-2026-0204": {5, "Vendor says no fix is available"},
		"CVE-2026-0205": {0, "A patch or fixed version is known"},
		"CVE-2026-0206": {0, "Fix status unknown"},
	} {
		sc, err := s.GetScore(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		c := sc.Components[len(sc.Components)-1]
		if c.Name != "No fix yet" || c.Points != want.points || c.Why != want.why {
			t.Errorf("%s: %+v, want %d %q", id, c, want.points, want.why)
		}
	}
}

// A GitHub repo keeps its first_seen when it is re-graded, and only graded
// rows that are not bare CVE-named candidates count as a PoC.
func TestUpsertRepoRegrades(t *testing.T) {
	s := emptyStore(t)
	ctx := context.Background()
	id := "CVE-2026-0301"
	if _, err := s.UpsertCVE(ctx, CVE{ID: id}); err != nil {
		t.Fatal(err)
	}
	hasPoC := func() bool {
		var n int
		if err := s.DB.QueryRow(`SELECT `+PoCExistsSQL("c.id")+` FROM cves c WHERE c.id=?`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n != 0
	}
	repo := Exploit{CVEID: id, Kind: "poc", Grade: "candidate", Source: "github", URL: "https://github.com/a/b", FirstSeen: "2026-01-01T00:00:00Z"}
	if added, err := s.UpsertRepo(ctx, repo); err != nil || !added {
		t.Fatalf("added=%v err=%v", added, err)
	}
	if hasPoC() {
		t.Fatal("bare candidate counted as PoC")
	}
	repo.Grade, repo.Description, repo.FirstSeen = "exploit", "RCE exploit", "2026-02-01T00:00:00Z"
	if added, err := s.UpsertRepo(ctx, repo); err != nil || added {
		t.Fatalf("regrade added=%v err=%v", added, err)
	}
	if !hasPoC() {
		t.Fatal("exploit-grade repo not counted as PoC")
	}
	repo.Kind, repo.Grade = "ref", ""
	if _, err := s.UpsertRepo(ctx, repo); err != nil {
		t.Fatal(err)
	}
	if hasPoC() {
		t.Fatal("related repo counted as PoC")
	}
	xs, err := s.ListExploits(ctx, id)
	if err != nil || len(xs) != 1 || xs[0].Kind != "ref" || xs[0].FirstSeen != "2026-01-01T00:00:00Z" || xs[0].Description != "RCE exploit" {
		t.Fatalf("exploits=%+v err=%v", xs, err)
	}
	// The poc_hint (CISA SSVC "poc") backs up a bare candidate.
	repo.Kind, repo.Grade = "poc", "candidate"
	if _, err = s.UpsertRepo(ctx, repo); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(`INSERT INTO signals(cve_id,source,kind,value,url,first_seen,updated_at) VALUES(?,'vulnrichment','poc_hint','poc','','x','x')`, id); err != nil {
		t.Fatal(err)
	}
	if !hasPoC() {
		t.Fatal("candidate with SSVC poc hint not counted")
	}
}
