package collect

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dune/internal/source/poc"
	"dune/internal/store"
)

// CVE-2025-38501, 2026-12-22: a CVE entered with CISA's "poc" hint, and the
// next archive scan matched a year-old repo. The repo is old news and the
// hint was already known, so nothing was published. Each case starts with
// the CVE known (or not) to an earlier PoC scan and then adds one part.
func TestPoCNewsNeedsANewPart(t *testing.T) {
	const id = "CVE-2025-38501"
	const old, recent = "2025-09-15T08:26:20Z", "2026-12-20T08:00:00Z"
	for _, tc := range []struct {
		name            string
		hintFirst, late bool // hint before the repo; CVE arrives after the first scan
		hintBaseline    bool
		created, pushed string
		want            int
	}{
		{"late CVE, hint first, old repo", true, true, false, old, old, 0},
		{"late CVE, hint first, recent repo", true, true, false, recent, recent, 0},
		{"known CVE, hint first, old repo", true, false, false, old, old, 0},
		{"known CVE, hint first, recent repo", true, false, false, recent, recent, 1},
		{"known CVE, old repo pushed again", true, false, false, old, recent, 1},
		{"known CVE, no dates", true, false, false, "", "", 1},
		{"repo first, new hint", false, false, false, old, old, 1},
		{"repo first, backfilled hint", false, false, true, old, old, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, c := setup(t)
			now := time.Date(2026, 12, 22, 2, 0, 0, 0, time.UTC)
			c.Now = func() time.Time { return now }
			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, "CVE-2025"), 0o755); err != nil {
				t.Fatal(err)
			}
			cve, hint := !tc.late, false
			c.Sources = append(c.Sources,
				&poc.Source{Store: st, LocalDir: dir, Now: c.Now},
				fake{"cveorg", func(ctx context.Context) error {
					if cve {
						if _, err := st.UpsertCVE(ctx, store.CVE{ID: id, Title: "ksmbd", Description: "d"}); err != nil {
							return err
						}
					}
					if !hint {
						return nil
					}
					if tc.hintBaseline {
						if err := st.MarkBaseline(ctx, nil, id, "vulnrichment"); err != nil {
							return err
						}
					}
					_, err := st.UpsertSignal(ctx, store.Signal{CVEID: id, Source: "vulnrichment", Kind: "poc_hint", Value: "SSVC Exploitation: poc"}, "2026-12-21T00:00:00Z")
					return err
				}, st})
			run := func() {
				t.Helper()
				if err := c.Run(context.Background(), false, 0); err != nil {
					t.Fatal(err)
				}
			}
			addRepo := func() {
				t.Helper()
				b := `[{"name":"KSMBDrain","html_url":"https://github.com/k/KSMBDrain","description":"CVE-2025-38501, KSMBDrain","created_at":"` + tc.created + `","pushed_at":"` + tc.pushed + `"}]`
				if err := os.WriteFile(filepath.Join(dir, "CVE-2025", id+".json"), []byte(b), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			run()
			run()
			if tc.hintFirst {
				cve, hint = true, true
				run()
				addRepo()
			} else {
				addRepo()
				run()
				hint = true
			}
			run()
			run()
			xs, err := st.ListExploits(context.Background(), id)
			if err != nil || len(xs) != 1 || xs[0].Grade != "candidate" || xs[0].Published != tc.created {
				t.Fatalf("exploits %+v err %v", xs, err)
			}
			if n := events(t, st, "poc_published"); n != tc.want {
				t.Fatalf("poc_published events %d, want %d", n, tc.want)
			}
		})
	}
}
