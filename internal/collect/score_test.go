package collect

import (
	"context"
	"testing"

	"dune/internal/source"
	"dune/internal/store"
)

func TestCollectStoresScoreAndRescoresAdvisoryOnlyChanges(t *testing.T) {
	st, c := setup(t)
	id := "CVE-2025-1234"
	status := ""
	c.Sources = []source.Source{fake{"kev", func(ctx context.Context) error {
		score := 9.8
		if _, e := st.UpsertCVE(ctx, store.CVE{ID: id, CVSSScore: &score, Vendors: []string{"Acme"}, Products: []string{"Widget Pro"}}); e != nil {
			return e
		}
		if _, e := st.UpsertKEV(ctx, store.KEV{CVEID: id, DateAdded: "2026-01-01"}); e != nil {
			return e
		}
		if status != "" {
			_, e := st.UpsertAdvisory(ctx, store.Advisory{Source: "msrc", ID: "ADV-1", CVEID: id, Status: status}, "2026-01-02T00:00:00Z")
			return e
		}
		return nil
	}, st}}
	if e := c.Run(context.Background(), false, 0); e != nil {
		t.Fatal(e)
	}
	var got int
	var kevAdded string
	if e := st.DB.QueryRow(`SELECT score,kev_added FROM scores WHERE cve_id=?`, id).Scan(&got, &kevAdded); e != nil {
		t.Fatal(e)
	}
	// KEV 40 + CVSS 25; fix status unknown scores nothing.
	if got != 65 || kevAdded != "2026-01-01" {
		t.Fatalf("score=%d kev_added=%q", got, kevAdded)
	}
	var n int
	if e := st.DB.QueryRow(`SELECT count(*) FROM cve_index WHERE cve_id=? AND ((kind='vendor' AND value='acme') OR (kind='product' AND value='widget_pro'))`, id).Scan(&n); e != nil || n != 2 {
		t.Fatalf("index rows=%d err=%v", n, e)
	}
	// An advisory marked fixed does not change risk facts but removes the
	// "no fix" points.
	status = "fixed 3"
	if e := c.Run(context.Background(), false, 0); e != nil {
		t.Fatal(e)
	}
	if e := st.DB.QueryRow(`SELECT score FROM scores WHERE cve_id=?`, id).Scan(&got); e != nil || got != 65 {
		t.Fatalf("score after fix=%d err=%v", got, e)
	}
}
