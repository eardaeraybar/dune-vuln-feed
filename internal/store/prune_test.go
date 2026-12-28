package store

import (
	"testing"
	"time"
)

func TestPrune(t *testing.T) {
	defer func(n int) { pruneBatch = n }(pruneBatch)
	pruneBatch = 2 // several rounds
	s := emptyStore(t)
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	exec := func(q string, a ...any) {
		t.Helper()
		if _, err := s.DB.Exec(q, a...); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"CVE-2026-1", "CVE-2026-2", "CVE-2026-3", "CVE-2026-4", "CVE-2026-5"} {
		exec(`INSERT INTO cves(id,title) VALUES(?,?)`, id, id)
	}
	exec(`INSERT INTO source_runs(id,source,started_at,status) VALUES(1,'nvd','2026-12-10T00:00:00Z','success'),(2,'nvd','2026-12-20T00:00:00Z','success')`)
	exec(`INSERT INTO touched_cves(run_id,cve_id) SELECT r.id,c.id FROM source_runs r, cves c`)
	exec(`INSERT INTO baselines(run_id,cve_id,source) SELECT r.id,c.id,'github' FROM source_runs r, cves c`)
	// CVE 1 is still scored; CVE 2 left the EPSS file long ago.
	exec(`INSERT INTO epss(cve_id,score,percentile,date) VALUES
		('CVE-2026-1',0.1,0.5,'2026-10-01'),('CVE-2026-1',0.2,0.5,'2026-10-02'),('CVE-2026-1',0.3,0.5,'2026-11-20'),('CVE-2026-1',0.4,0.5,'2026-12-21'),
		('CVE-2026-2',0.1,0.5,'2026-09-01'),('CVE-2026-2',0.2,0.5,'2026-09-02')`)
	// CVE 1 crossed 10% on a day whose rows are about to go.
	exec(`UPDATE epss SET score=0.05 WHERE cve_id='CVE-2026-1' AND date='2026-10-01'`)
	crossed := func() (d string) {
		t.Helper()
		if err := s.RefreshDerived(t.Context(), nil, "CVE-2026-1", now); err != nil {
			t.Fatal(err)
		}
		if err := s.DB.QueryRow(`SELECT epss_crossed FROM scores WHERE cve_id='CVE-2026-1'`).Scan(&d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := crossed(); d != "2026-10-02" {
		t.Fatalf("crossed = %q before pruning", d)
	}
	n, err := s.Prune(t.Context(), now)
	if err != nil || n != 5+5+3 {
		t.Fatalf("Prune = %d, %v; want 13", n, err)
	}
	for q, want := range map[string]int{
		`SELECT count(*) FROM touched_cves WHERE run_id=2`:                           5,
		`SELECT count(*) FROM touched_cves WHERE run_id=1`:                           0,
		`SELECT count(*) FROM baselines`:                                             5,
		`SELECT count(*) FROM source_runs`:                                           2,
		`SELECT count(*) FROM epss WHERE cve_id='CVE-2026-1' AND date>='2026-11-20'`: 2,
		`SELECT count(*) FROM epss WHERE cve_id='CVE-2026-2' AND date='2026-09-02'`:  1,
		`SELECT count(*) FROM epss`:                                                  3,
	} {
		var got int
		if err := s.DB.QueryRow(q).Scan(&got); err != nil || got != want {
			t.Errorf("%s = %d, %v; want %d", q, got, err, want)
		}
	}
	if d := crossed(); d != "2026-10-02" {
		t.Errorf("crossed = %q after pruning, want the stored date", d)
	}
	exec(`INSERT INTO epss(cve_id,score,percentile,date) VALUES('CVE-2026-1',0.02,0.5,'2026-12-22')`)
	if d := crossed(); d != "" {
		t.Errorf("crossed = %q after EPSS fell below the threshold", d)
	}
	if n, err = s.Prune(t.Context(), now); n != 0 || err != nil {
		t.Errorf("second Prune = %d, %v", n, err)
	}
}
