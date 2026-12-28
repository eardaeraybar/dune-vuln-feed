package collect

import (
	"context"
	"strings"
	"testing"
	"time"

	"dune/internal/source"
	"dune/internal/source/exploitdb"
	"dune/internal/source/metasploit"
	"dune/internal/source/poc"
	"dune/internal/source/sourcetest"
	"dune/internal/store"
)

// vulnrichmentFake mimics cveorg: on the first run it only creates the CVE;
// later runs write CISA's "exploitation: active" decision, as a backfill
// (baseline) or as a delta update (news).
func vulnrichmentFake(st store.Store, active, backfill *bool) fake {
	return fake{"cveorg", func(ctx context.Context) error {
		if _, err := st.UpsertCVE(ctx, store.CVE{ID: "CVE-2022-41080", Title: "Exchange EoP", Description: "d"}); err != nil {
			return err
		}
		if !*active {
			return nil
		}
		tx, err := st.DB.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if *backfill {
			if err = st.MarkBaseline(ctx, tx, "CVE-2022-41080", "vulnrichment"); err != nil {
				return err
			}
		}
		if _, err = st.UpsertSignal(ctx, store.Signal{CVEID: "CVE-2022-41080", Source: "vulnrichment", Kind: "itw", Value: "SSVC Exploitation: active"}, "2026-01-02T00:00:00Z", tx); err != nil {
			return err
		}
		return tx.Commit()
	}, st}
}

// An old CVE whose years-old SSVC decision is found by a CVE.org backfill
// must not notify as "exploited in the wild" (or "now high risk").
func TestCVEOrgBackfillIsNotNews(t *testing.T) {
	for _, tc := range []struct {
		backfill bool
		want     int
	}{{true, 0}, {false, 1}} {
		st, c := setup(t)
		active, backfill := false, tc.backfill
		c.Sources = append(c.Sources, vulnrichmentFake(st, &active, &backfill))
		if err := c.Run(context.Background(), false, 0); err != nil {
			t.Fatal(err)
		}
		active = true
		if err := c.Run(context.Background(), false, 0); err != nil {
			t.Fatal(err)
		}
		if n := events(t, st, "exploited_in_wild"); n != tc.want {
			t.Fatalf("backfill=%v: exploited_in_wild events %d, want %d", tc.backfill, n, tc.want)
		}
		if n := events(t, st, "high_risk_added"); n != tc.want {
			t.Fatalf("backfill=%v: high_risk_added events %d, want %d", tc.backfill, n, tc.want)
		}
	}
}

// A CVE that enters the database after the PoC archive was last scanned gets
// its (old) PoCs on the next scan; that is not a "PoC published" event.
func TestLateMatchedPoCIsNotNews(t *testing.T) {
	st, c := setup(t)
	create := false
	c.Sources = append(c.Sources,
		&poc.Source{Store: st, LocalDir: "../../testdata/poc"},
		fake{"nvd", func(ctx context.Context) error {
			if _, err := st.UpsertCVE(ctx, store.CVE{ID: "CVE-2025-0001", Title: "t", Description: "d"}); err != nil {
				return err
			}
			if !create {
				return nil
			}
			_, err := st.UpsertCVE(ctx, store.CVE{ID: "CVE-2025-0003", Title: "old", Description: "d"})
			return err
		}, st})
	ctx := context.Background()
	for i := 0; i < 3; i++ { // establish; CVE arrives after the PoC scan; PoC scan matches it
		create = i >= 1
		if err := c.Run(ctx, false, 0); err != nil {
			t.Fatal(err)
		}
	}
	var pocs int
	st.DB.QueryRow(`SELECT count(*) FROM exploits WHERE cve_id='CVE-2025-0003'`).Scan(&pocs)
	if pocs == 0 {
		t.Fatal("PoC was not imported")
	}
	if n := events(t, st, "poc_published") + events(t, st, "high_risk_added"); n != 0 {
		t.Fatalf("late-matched PoC produced %d events", n)
	}
}

// kevListFake puts ids in CISA KEV (creating a stub row if NVD has not seen it).
func kevListFake(st store.Store, ids *[]string) fake {
	return fake{"kev", func(ctx context.Context) error {
		for _, id := range *ids {
			if err := st.EnsureCVE(ctx, nil, id, ""); err != nil {
				return err
			}
			if _, err := st.UpsertKEV(ctx, store.KEV{CVEID: id, Name: "n", DateAdded: "2023-01-10"}); err != nil {
				return err
			}
		}
		return nil
	}, st}
}

// A CVE already in KEV is known exploited: a later "exploited in the wild"
// report about it is not news. A CVE that joins KEV notifies once, as
// kev_added, and a CVE outside KEV still raises exploited_in_wild.
func TestKnownExploitedIsNotNews(t *testing.T) {
	st, c := setup(t)
	kevIDs := []string{"CVE-2022-0001"}
	itw := []string{}
	c.Sources = append(c.Sources, kevListFake(st, &kevIDs), fake{"p0itw", func(ctx context.Context) error {
		for _, id := range itw {
			if err := st.EnsureCVE(ctx, nil, id, ""); err != nil {
				return err
			}
			if _, err := st.UpsertSignal(ctx, store.Signal{CVEID: id, Source: "p0itw", Kind: "itw", Value: "x"}, "2026-01-02T00:00:00Z"); err != nil {
				return err
			}
		}
		return nil
	}, st})
	ctx := context.Background()
	if err := c.Run(ctx, false, 0); err != nil { // both sources establish
		t.Fatal(err)
	}
	// Old KEV CVE reported exploited again; CVE-2022-0002 joins KEV and is
	// reported in the same run; CVE-2026-0009 is outside KEV.
	kevIDs = append(kevIDs, "CVE-2022-0002")
	itw = []string{"CVE-2022-0001", "CVE-2022-0002", "CVE-2026-0009"}
	if err := c.Run(ctx, false, 0); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	rows, err := st.DB.Query(`SELECT cve_id, group_concat(type) FROM events GROUP BY cve_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, types string
		rows.Scan(&id, &types)
		got[id] = types
	}
	if got["CVE-2022-0001"] != "" {
		t.Errorf("old KEV CVE notified again: %q", got["CVE-2022-0001"])
	}
	if g := got["CVE-2022-0002"]; !strings.Contains(g, "kev_added") || strings.Contains(g, "exploited_in_wild") {
		t.Errorf("new KEV CVE events %q, want kev_added and no exploited_in_wild", g)
	}
	if n := events(t, st, "exploited_in_wild"); n != 1 {
		t.Errorf("exploited_in_wild events %d, want 1 (CVE-2026-0009)", n)
	}
}

// NVD's first record for a stub (an old KEV CVE that NVD had not filled
// yet) is a baseline: its "Patch" references are not "patch available" news.
// The same change on a CVE NVD already knew still notifies.
func TestStubNVDFillIsNotNews(t *testing.T) {
	st, c := setup(t)
	kevIDs := []string{"CVE-2019-0001", "CVE-2019-0002"}
	patched := false
	c.Sources = append(c.Sources, fake{"nvd", func(ctx context.Context) error {
		var refs []store.Reference
		if patched {
			refs = []store.Reference{{URL: "https://example.test/fix", Tags: []string{"Patch"}}}
		}
		if _, err := st.UpsertCVE(ctx, store.CVE{ID: "CVE-2019-0002", Title: "known", Description: "d", References: refs}); err != nil {
			return err
		}
		if !patched {
			return nil
		}
		_, err := st.UpsertCVE(ctx, store.CVE{ID: "CVE-2019-0001", Title: "stub fill", Description: "d", References: refs})
		return err
	}, st}, kevListFake(st, &kevIDs))
	ctx := context.Background()
	if err := c.Run(ctx, false, 0); err != nil {
		t.Fatal(err)
	}
	patched = true
	if err := c.Run(ctx, false, 0); err != nil {
		t.Fatal(err)
	}
	var stub, known int
	st.DB.QueryRow(`SELECT count(*) FROM events WHERE type='patch_available' AND cve_id='CVE-2019-0001'`).Scan(&stub)
	st.DB.QueryRow(`SELECT count(*) FROM events WHERE type='patch_available' AND cve_id='CVE-2019-0002'`).Scan(&known)
	if stub != 0 || known != 1 {
		t.Fatalf("patch_available: stub fill %d (want 0), known CVE %d (want 1)", stub, known)
	}
	var needs int
	st.DB.QueryRow(`SELECT needs_nvd FROM cves WHERE id='CVE-2019-0001'`).Scan(&needs)
	if needs != 0 {
		t.Fatal("stub still flagged needs_nvd")
	}
}

// Exploit-DB re-tags old rows: on 2026-12-21 it added CVE-2003-0545 to a
// 2003 exploit (date_updated changed, date_published did not). An exploit
// published long ago is not "exploit published" news; a recent one is.
func TestRetaggedOldExploitIsNotNews(t *testing.T) {
	st, c := setup(t)
	const head = "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url\n"
	r := &sourcetest.Router{Bodies: map[string]string{"https://x.invalid/edb.csv": head}}
	c.Sources = append(c.Sources,
		fake{"nvd", func(ctx context.Context) error {
			for _, id := range []string{"CVE-2003-0545", "CVE-2026-0100"} {
				if _, err := st.UpsertCVE(ctx, store.CVE{ID: id, Title: "t", Description: "d"}); err != nil {
					return err
				}
			}
			return nil
		}, st},
		&exploitdb.Source{Store: st, Client: &source.HTTPClient{Client: sourcetest.Client(r), Retries: -1}, URL: "https://x.invalid/edb.csv",
			Now: func() time.Time { return time.Date(2026, 12, 21, 15, 0, 0, 0, time.UTC) }})
	ctx := context.Background()
	if err := c.Run(ctx, false, 0); err != nil {
		t.Fatal(err)
	}
	r.Bodies["https://x.invalid/edb.csv"] = head +
		`23199,exploits/multiple/remote/23199.c,"OpenSSL ASN.1 Parsing",2003-10-09,a,remote,multiple,,2003-10-09,2026-12-21,1,CVE-2003-0545,,,,,` + "\n" +
		`60001,exploits/linux/remote/60001.py,"Fresh exploit",2026-12-15,b,remote,linux,,2026-12-15,2026-12-21,0,CVE-2026-0100,,,,,` + "\n"
	if err := c.Run(ctx, false, 0); err != nil {
		t.Fatal(err)
	}
	var rows int
	st.DB.QueryRow(`SELECT count(*) FROM exploits WHERE source='exploitdb'`).Scan(&rows)
	if rows != 2 {
		t.Fatalf("exploitdb rows %d, want 2 (old exploits are still recorded)", rows)
	}
	var old, fresh int
	st.DB.QueryRow(`SELECT count(*) FROM events WHERE type='exp_published' AND cve_id='CVE-2003-0545'`).Scan(&old)
	st.DB.QueryRow(`SELECT count(*) FROM events WHERE type='exp_published' AND cve_id='CVE-2026-0100'`).Scan(&fresh)
	if old != 0 || fresh != 1 {
		t.Fatalf("exp_published: re-tagged 2003 exploit %d (want 0), fresh exploit %d (want 1)", old, fresh)
	}
}

// Metasploit re-tags old modules: on 2026-12-21 it added CVE-2013-10036 to
// an old exploit module. A module seen by an earlier scan is not news when it
// gains a CVE reference; a module never seen before is.
func TestRetaggedMetasploitModuleIsNotNews(t *testing.T) {
	st, c := setup(t)
	mod := func(name, cves string) string {
		return `"exploit_` + name + `":{"fullname":"exploit/` + name + `","type":"exploit","path":"/modules/exploits/` + name + `.rb","references":[` + cves + `]}`
	}
	r := &sourcetest.Router{Bodies: map[string]string{"https://x.invalid/msf.json": "{" + mod("old", `"OSVDB-1"`) + "}"}}
	c.Sources = append(c.Sources,
		fake{"nvd", func(ctx context.Context) error {
			for _, id := range []string{"CVE-2013-10036", "CVE-2026-0200"} {
				if _, err := st.UpsertCVE(ctx, store.CVE{ID: id, Title: "t", Description: "d"}); err != nil {
					return err
				}
			}
			return nil
		}, st},
		&metasploit.Source{Store: st, Client: &source.HTTPClient{Client: sourcetest.Client(r), Retries: -1}, URL: "https://x.invalid/msf.json"})
	ctx := context.Background()
	if err := c.Run(ctx, false, 0); err != nil {
		t.Fatal(err)
	}
	r.Bodies["https://x.invalid/msf.json"] = "{" + mod("old", `"OSVDB-1","CVE-2013-10036"`) + "," + mod("new", `"CVE-2026-0200"`) + "}"
	if err := c.Run(ctx, false, 0); err != nil {
		t.Fatal(err)
	}
	var rows int
	st.DB.QueryRow(`SELECT count(*) FROM exploits WHERE source='metasploit'`).Scan(&rows)
	if rows != 2 {
		t.Fatalf("metasploit rows %d, want 2 (re-tagged modules are still recorded)", rows)
	}
	var old, fresh int
	st.DB.QueryRow(`SELECT count(*) FROM events WHERE type='exp_published' AND cve_id='CVE-2013-10036'`).Scan(&old)
	st.DB.QueryRow(`SELECT count(*) FROM events WHERE type='exp_published' AND cve_id='CVE-2026-0200'`).Scan(&fresh)
	if old != 0 || fresh != 1 {
		t.Fatalf("exp_published: re-tagged module %d (want 0), new module %d (want 1)", old, fresh)
	}
}
