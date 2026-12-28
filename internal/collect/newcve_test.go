package collect

import (
	"context"
	"testing"

	"dune/internal/store"
)

func newCVEs(t *testing.T, st store.Store) map[string]int {
	t.Helper()
	rows, err := st.DB.Query(`SELECT cve_id,count(*) FROM events WHERE type='new_cve' GROUP BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err = rows.Scan(&id, &n); err != nil {
			t.Fatal(err)
		}
		out[id] = n
	}
	return out
}

// "New CVE" is announced once, when a recent CVE first has vendor or product
// names (from NVD or, later, from the CNA record); never for the baseline
// import, old CVEs, rejected CVEs or a backfill.
func TestNewCVEEvent(t *testing.T) {
	st, c := setup(t)
	step := 0
	c.Sources = append(c.Sources, fake{"nvd", func(ctx context.Context) error {
		up := func(v store.CVE) error { _, err := st.UpsertCVE(ctx, v); return err }
		if err := up(store.CVE{ID: "CVE-2025-0100", Title: "baseline", Description: "d", Published: "2025-12-30T10:00:00.000", Vendors: []string{"acme"}, Products: []string{"foo"}}); err != nil {
			return err
		}
		if step >= 1 {
			for _, v := range []store.CVE{
				{ID: "CVE-2025-0101", Title: "named", Description: "d", Published: "2025-12-31T10:00:00.000", Vendors: []string{"wordpress"}, Products: []string{"wordpress"}},
				{ID: "CVE-2025-0102", Title: "unnamed", Description: "d", Published: "2026-01-01T10:00:00.000"},
				{ID: "CVE-2019-0103", Title: "old", Description: "d", Published: "2019-05-01T10:00:00.000"},
			} {
				if err := up(v); err != nil {
					return err
				}
			}
		}
		if step >= 2 {
			// The CNA lists arrive on a later run.
			for _, id := range []string{"CVE-2025-0102", "CVE-2019-0103"} {
				if err := st.SetCNAAffected(ctx, id, []string{"tenable,_inc."}, []string{"nessus"}, "2026-01-02T00:00:00Z"); err != nil {
					return err
				}
			}
		}
		return nil
	}, st})
	ctx := context.Background()
	for step = 0; step < 4; step++ {
		if err := c.Run(ctx, false, 0); err != nil {
			t.Fatal(err)
		}
	}
	got := newCVEs(t, st)
	want := map[string]int{"CVE-2025-0101": 1, "CVE-2025-0102": 1}
	if len(got) != len(want) || got["CVE-2025-0101"] != 1 || got["CVE-2025-0102"] != 1 {
		t.Fatalf("new_cve events %v, want %v", got, want)
	}
}

func TestNewCVESkipsBackfillAndRejected(t *testing.T) {
	st, c := setup(t)
	step := 0
	c.Sources = append(c.Sources, fake{"nvd", func(ctx context.Context) error {
		if _, err := st.UpsertCVE(ctx, store.CVE{ID: "CVE-2025-0200", Title: "seed", Description: "d"}); err != nil {
			return err
		}
		switch step {
		case 1:
			_, err := st.UpsertCVE(ctx, store.CVE{ID: "CVE-2025-0201", Title: "backfilled", Description: "d", Published: "2026-01-01T00:00:00.000", Vendors: []string{"acme"}})
			return err
		case 2:
			if _, err := st.UpsertCVE(ctx, store.CVE{ID: "CVE-2025-0202", Title: "rejected", Description: "d", Published: "2026-01-01T00:00:00.000", Vendors: []string{"acme"}}); err != nil {
				return err
			}
			_, err := st.DB.ExecContext(ctx, `UPDATE cves SET rejected=1 WHERE id='CVE-2025-0202'`)
			return err
		}
		return nil
	}, st})
	ctx := context.Background()
	if err := c.Run(ctx, false, 0); err != nil {
		t.Fatal(err)
	}
	step = 1
	if err := c.Run(ctx, true, 30); err != nil {
		t.Fatal(err)
	}
	step = 2
	if err := c.Run(ctx, false, 0); err != nil {
		t.Fatal(err)
	}
	if got := newCVEs(t, st); len(got) != 0 {
		t.Fatalf("new_cve events %v, want none", got)
	}
}
