package collect

import (
	"context"
	"testing"

	"dune/internal/store"
)

// itwFake reports CVE-2026-0001 as exploited in the wild once `on` is true.
func itwFake(st store.Store, on *bool) fake {
	return fake{"p0itw", func(ctx context.Context) error {
		if _, err := st.UpsertCVE(ctx, store.CVE{ID: "CVE-2026-0001", Title: "t", Description: "d"}); err != nil {
			return err
		}
		if !*on {
			return nil
		}
		tx, err := st.DB.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err = st.UpsertSignal(ctx, store.Signal{CVEID: "CVE-2026-0001", Source: "p0itw", Kind: "itw", Value: "x"}, "2026-01-02T00:00:00Z", tx); err != nil {
			return err
		}
		return tx.Commit()
	}, st}
}

func events(t *testing.T, st store.Store, typ string) int {
	t.Helper()
	var n int
	st.DB.QueryRow(`SELECT count(*) FROM events WHERE type=?`, typ).Scan(&n)
	return n
}

func TestExploitedInWildEventAndRiskReason(t *testing.T) {
	st, c := setup(t)
	on := false
	c.Sources = append(c.Sources, itwFake(st, &on))
	if err := c.Run(context.Background(), false, 0); err != nil {
		t.Fatal(err)
	}
	on = true
	if err := c.Run(context.Background(), false, 0); err != nil {
		t.Fatal(err)
	}
	if n := events(t, st, "exploited_in_wild"); n != 1 {
		t.Fatalf("exploited_in_wild events %d", n)
	}
	if n := events(t, st, "high_risk_added"); n != 1 {
		t.Fatalf("high_risk_added events %d", n)
	}
	r, err := st.GetRisk(context.Background(), "CVE-2026-0001")
	if err != nil || !r.High || len(r.Reasons) != 1 || r.Reasons[0] != "p0itw" {
		t.Fatalf("risk %+v %v", r, err)
	}
	if err := c.Run(context.Background(), false, 0); err != nil {
		t.Fatal(err)
	}
	if n := events(t, st, "exploited_in_wild"); n != 1 {
		t.Fatal("event repeated")
	}
}

func TestExploitedInWildFirstRunIsSilent(t *testing.T) {
	st, c := setup(t)
	on := true
	c.Sources = append(c.Sources, itwFake(st, &on))
	if err := c.Run(context.Background(), false, 0); err != nil {
		t.Fatal(err)
	}
	if n := events(t, st, "exploited_in_wild") + events(t, st, "high_risk_added"); n != 0 {
		t.Fatalf("first import produced %d events", n)
	}
}

// The circl run writes signals named enisa and circl: its first import is
// silent, a CVE listed later is news.
func TestCIRCLFirstRunIsSilentThenNews(t *testing.T) {
	st, c := setup(t)
	ids := map[string]string{"CVE-2026-0001": "enisa", "CVE-2026-0002": "circl"}
	c.Sources = append(c.Sources, fake{"circl", func(ctx context.Context) error {
		for id, src := range ids {
			if err := st.EnsureCVE(ctx, nil, id, ""); err != nil {
				return err
			}
			if _, err := st.UpsertSignal(ctx, store.Signal{CVEID: id, Source: src, Kind: "itw", Value: "x"}, "2026-01-02T00:00:00Z"); err != nil {
				return err
			}
		}
		return nil
	}, st})
	if err := c.Run(context.Background(), false, 0); err != nil {
		t.Fatal(err)
	}
	if n := events(t, st, "exploited_in_wild") + events(t, st, "high_risk_added"); n != 0 {
		t.Fatalf("first import produced %d events", n)
	}
	for id, src := range ids {
		if r, err := st.GetRisk(context.Background(), id); err != nil || !r.High || len(r.Reasons) != 1 || r.Reasons[0] != src {
			t.Fatalf("%s risk %+v %v", id, r, err)
		}
	}
	ids["CVE-2026-0003"] = "enisa"
	if err := c.Run(context.Background(), false, 0); err != nil {
		t.Fatal(err)
	}
	if a, b := events(t, st, "exploited_in_wild"), events(t, st, "high_risk_added"); a != 1 || b != 1 {
		t.Fatalf("new entry: exploited %d, high risk %d, want 1 and 1", a, b)
	}
}
