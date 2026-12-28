package collect

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"dune/internal/source/poc"
	"dune/internal/store"
)

type repoSpec struct {
	cve, url, name, desc string
	topics               []string
}

// githubFake imports the repos in *repos as the PoC archive would.
func githubFake(st store.Store, repos *[]repoSpec) fake {
	return fake{"poc", func(ctx context.Context) error {
		for _, r := range *repos {
			kind, grade := poc.Classify(r.cve, r.name, r.desc, r.topics)
			if _, err := st.UpsertRepo(ctx, store.Exploit{CVEID: r.cve, Kind: kind, Grade: grade, Source: "github", URL: r.url, FirstSeen: "2026-01-02T00:00:00Z", Description: r.desc}); err != nil {
				return err
			}
		}
		return nil
	}, st}
}

func pocPayloads(t *testing.T, st store.Store) map[string]string {
	t.Helper()
	rows, err := st.DB.Query(`SELECT cve_id,payload FROM events WHERE type='poc_published'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, p string
		if err = rows.Scan(&id, &p); err != nil {
			t.Fatal(err)
		}
		out[id] = p
	}
	return out
}

// GitHub repos are graded: a mitigation repo is not a PoC, a repo that only
// carries the CVE id does not notify, a repo that says it is an exploit
// notifies as unverified, and a Metasploit module notifies as verified.
func TestPoCEventsFollowRepoGrade(t *testing.T) {
	st, c := setup(t)
	ids := []string{"CVE-2026-0101", "CVE-2026-0102", "CVE-2026-0103", "CVE-2026-0104"}
	var repos []repoSpec
	msf := false
	c.Sources = append(c.Sources,
		fake{"nvd", func(ctx context.Context) error {
			for _, id := range ids {
				cvss := 9.8
				if _, err := st.UpsertCVE(ctx, store.CVE{ID: id, Title: "t", Description: "d", CVSSScore: &cvss}); err != nil {
					return err
				}
			}
			return nil
		}, st},
		githubFake(st, &repos),
		fake{"metasploit", func(ctx context.Context) error {
			if !msf {
				return nil
			}
			_, err := st.UpsertExploit(ctx, store.Exploit{CVEID: "CVE-2026-0104", Kind: "poc", Source: "metasploit", URL: "https://github.com/rapid7/metasploit-framework/blob/master/modules/x.rb", FirstSeen: "2026-01-02T00:00:00Z"})
			return err
		}, st})
	ctx := context.Background()
	if err := c.Run(ctx, false, 0); err != nil { // establish every source
		t.Fatal(err)
	}
	repos = []repoSpec{
		{"CVE-2026-0101", "https://github.com/a/shield", "sap-saml-ebpf-shield", "CVE-2026-0101 eBPF HTTP shield lab: observation, containment and telemetry", nil},
		{"CVE-2026-0102", "https://github.com/b/CVE-2026-0102", "CVE-2026-0102", "", nil},
		{"CVE-2026-0103", "https://github.com/c/CVE-2026-0103-PoC", "CVE-2026-0103-PoC", "Linux kernel LPE: OOB write, stack pivot to ROP", []string{"exploit", "privilege-escalation"}},
	}
	msf = true
	if err := c.Run(ctx, false, 0); err != nil {
		t.Fatal(err)
	}
	got := pocPayloads(t, st)
	want := map[string]string{"CVE-2026-0103": `{"confidence":"unverified"}`, "CVE-2026-0104": `{"confidence":"verified"}`}
	if len(got) != len(want) || got["CVE-2026-0103"] != want["CVE-2026-0103"] || got["CVE-2026-0104"] != want["CVE-2026-0104"] {
		t.Fatalf("poc_published events %v, want %v", got, want)
	}
	// Neither the mitigation repo nor the bare CVE-named repo makes the CVE
	// high risk through "cvss+poc".
	for _, id := range []string{"CVE-2026-0101", "CVE-2026-0102"} {
		var reasons string
		st.DB.QueryRow(`SELECT reasons FROM risk WHERE cve_id=?`, id).Scan(&reasons)
		if reasons != "[]" {
			t.Errorf("%s risk reasons %s", id, reasons)
		}
	}
	var kind string
	st.DB.QueryRow(`SELECT kind FROM exploits WHERE cve_id='CVE-2026-0101'`).Scan(&kind)
	if kind != "ref" {
		t.Errorf("mitigation repo stored as %q", kind)
	}
	// A real exploit repo for the CVE that only had a CVE-named repo is news.
	repos = append(repos, repoSpec{"CVE-2026-0102", "https://github.com/d/x", "x", "Proof of concept for CVE-2026-0102 (RCE)", nil})
	if err := c.Run(ctx, false, 0); err != nil {
		t.Fatal(err)
	}
	if p := pocPayloads(t, st)["CVE-2026-0102"]; p != `{"confidence":"unverified"}` {
		t.Fatalf("CVE-2026-0102 poc_published payload %q", p)
	}
}

// An EPSS jump notifies once: re-evaluating the CVE later the same day
// (another source changed its facts) does not repeat it.
func TestEPSSJumpNotRepeatedOnRetouch(t *testing.T) {
	st, c := setup(t)
	id := "CVE-2026-0401"
	day := 0
	touch := false
	c.Sources = append(c.Sources,
		fake{"epss", func(ctx context.Context) error {
			if err := st.EnsureCVE(ctx, nil, id, ""); err != nil {
				return err
			}
			scores := []float64{0.01, 0.6}
			if day >= len(scores) {
				return nil
			}
			_, err := st.InsertEPSS(ctx, store.EPSS{CVEID: id, Score: scores[day], Date: []string{"2026-01-01", "2026-01-02"}[day]})
			return err
		}, st},
		fake{"poc", func(ctx context.Context) error {
			if !touch {
				return nil
			}
			_, err := st.UpsertRepo(ctx, store.Exploit{CVEID: id, Kind: "poc", Grade: "exploit", Source: "github", URL: "https://github.com/a/poc", FirstSeen: "2026-01-02T00:00:00Z", Description: "RCE exploit"})
			return err
		}, st})
	ctx := context.Background()
	for day = 0; day < 2; day++ {
		if err := c.Run(ctx, false, 0); err != nil {
			t.Fatal(err)
		}
	}
	touch = true
	if err := c.Run(ctx, false, 0); err != nil {
		t.Fatal(err)
	}
	if n := events(t, st, "epss_jump"); n != 1 {
		t.Fatalf("epss_jump events %d, want 1", n)
	}
}

// A second, genuine jump on a later EPSS day is announced even though the
// first jump's event was written after that day (here: the run happens long
// after the EPSS dates, as in a backfill or a lagging collector).
func TestEPSSJumpOnLaterDayNotSuppressed(t *testing.T) {
	st, c := setup(t)
	c.Now = func() time.Time { return time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC) }
	id := "CVE-2026-0402"
	day := 0
	scores := []float64{0.01, 0.6, 0.01, 0.6}
	c.Sources = append(c.Sources, fake{"epss", func(ctx context.Context) error {
		if err := st.EnsureCVE(ctx, nil, id, ""); err != nil {
			return err
		}
		_, err := st.InsertEPSS(ctx, store.EPSS{CVEID: id, Score: scores[day], Date: fmt.Sprintf("2026-01-0%d", day+1)})
		return err
	}, st})
	ctx := context.Background()
	for day = 0; day < len(scores); day++ {
		if err := c.Run(ctx, false, 0); err != nil {
			t.Fatal(err)
		}
	}
	if n := events(t, st, "epss_jump"); n != 2 {
		t.Fatalf("epss_jump events %d, want 2", n)
	}
	var p string
	st.DB.QueryRow(`SELECT payload FROM events WHERE cve_id=? AND type='epss_jump' ORDER BY id DESC LIMIT 1`, id).Scan(&p)
	if !strings.Contains(p, `"day":"2026-01-04"`) {
		t.Errorf("payload %s has no EPSS day", p)
	}
}
