package collect

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dune/internal/db"
	"dune/internal/risk"
	"dune/internal/source"
	"dune/internal/source/kev"
	"dune/internal/source/sourcetest"
	"dune/internal/store"
)

type fake struct {
	name string
	run  func(context.Context) error
	st   store.Store
}

func (f fake) Name() string { return f.name }
func (f fake) Fetch(ctx context.Context, _ time.Time) error {
	return source.Run(ctx, f.st, f.name, func(runCtx context.Context) (int, error) { return 0, f.run(runCtx) })
}
func setup(t *testing.T) (store.Store, *Collector) {
	t.Helper()
	d, e := db.Open(filepath.Join(t.TempDir(), "x.db"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { d.Close() })
	st := store.Store{DB: d}
	return st, &Collector{Store: st, Now: func() time.Time { return time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC) }}
}
func kevFake(st store.Store) source.Source {
	return fake{"kev", func(runCtx context.Context) error {
		ctx := runCtx
		_, e := st.UpsertCVE(ctx, store.CVE{ID: "CVE-2025-1234"})
		if e != nil {
			return e
		}
		_, e = st.UpsertKEV(ctx, store.KEV{CVEID: "CVE-2025-1234"})
		return e
	}, st}
}

func realKEVSource(t *testing.T, st store.Store, transport *sourcetest.Response) *kev.Source {
	t.Helper()
	return &kev.Source{
		Store: st, BaseURL: "https://fixture.invalid/kev",
		Client: &source.HTTPClient{Client: &http.Client{Transport: transport}},
	}
}

func readKEVFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSnapshotTouchedHandlesFortyThousandCVEs(t *testing.T) {
	st, _ := setup(t)
	ctx := context.Background()
	started := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	tx, err := st.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO source_runs(source,started_at,status) VALUES('nvd',?,'running')`, started.Format(time.RFC3339Nano))
	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	runID, err := result.LastInsertId()
	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	cveStmt, err := tx.PrepareContext(ctx, `INSERT INTO cves(id) VALUES(?)`)
	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	touchedStmt, err := tx.PrepareContext(ctx, `INSERT INTO touched_cves(run_id,cve_id) VALUES(?,?)`)
	if err != nil {
		cveStmt.Close()
		tx.Rollback()
		t.Fatal(err)
	}
	for i := 0; i < 40000; i++ {
		id := fmt.Sprintf("CVE-2026-%04d", i)
		if _, err = cveStmt.ExecContext(ctx, id); err != nil {
			break
		}
		if _, err = touchedStmt.ExecContext(ctx, runID, id); err != nil {
			break
		}
	}
	cveStmt.Close()
	touchedStmt.Close()
	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	facts, err := snapshotTouched(ctx, st.DB, started)
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 40000 {
		t.Fatalf("snapshot returned %d CVEs, want 40000", len(facts))
	}
}

func TestBackfillWithRealKEVSourcePopulatesWithoutEvents(t *testing.T) {
	st, c := setup(t)
	transport := &sourcetest.Response{Body: readKEVFixture(t, "kev-base.json")}
	c.Sources = []source.Source{realKEVSource(t, st, transport)}
	if err := c.Run(context.Background(), true, 30); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := st.DB.QueryRow("SELECT count(*) FROM kev").Scan(&n); err != nil || n != 1 {
		t.Fatalf("kev rows=%d err=%v", n, err)
	}
	if got := count(t, st); got != 0 {
		t.Fatalf("backfill emitted %d events", got)
	}
}

func TestRealKEVSourceNewEntryEmitsAcceptanceEvents(t *testing.T) {
	st, c := setup(t)
	transport := &sourcetest.Response{Body: readKEVFixture(t, "kev-base.json")}
	s := realKEVSource(t, st, transport)
	c.Sources = []source.Source{s}
	if err := c.Run(context.Background(), false, 0); err != nil {
		t.Fatal(err)
	}
	if got := count(t, st); got != 0 {
		t.Fatalf("baseline emitted %d events", got)
	}
	transport.Body = readKEVFixture(t, "kev-plus-one.json")
	if err := c.Run(context.Background(), false, 0); err != nil {
		t.Fatal(err)
	}
	var kevAdded, highRiskAdded int
	if err := st.DB.QueryRow(`SELECT count(*) FROM events WHERE cve_id='CVE-2025-0002' AND type='kev_added'`).Scan(&kevAdded); err != nil {
		t.Fatal(err)
	}
	if err := st.DB.QueryRow(`SELECT count(*) FROM events WHERE cve_id='CVE-2025-0002' AND type='high_risk_added'`).Scan(&highRiskAdded); err != nil {
		t.Fatal(err)
	}
	if kevAdded != 1 || highRiskAdded != 1 || count(t, st) != 2 {
		t.Fatalf("events kev_added=%d high_risk_added=%d total=%d", kevAdded, highRiskAdded, count(t, st))
	}
}
func count(t *testing.T, st store.Store) int {
	t.Helper()
	var n int
	if e := st.DB.QueryRow("SELECT count(*) FROM events").Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}
func TestBackfillPopulatesKEVWithoutEvents(t *testing.T) {
	st, c := setup(t)
	c.Sources = []source.Source{kevFake(st)}
	if e := c.Run(context.Background(), true, 30); e != nil {
		t.Fatal(e)
	}
	var n int
	if e := st.DB.QueryRow("SELECT count(*) FROM kev").Scan(&n); e != nil || n != 1 {
		t.Fatalf("kev=%d err=%v", n, e)
	}
	if n := count(t, st); n != 0 {
		t.Fatalf("events=%d", n)
	}
}
func TestCollectIdempotentOnSecondRun(t *testing.T) {
	st, c := setup(t)
	c.Sources = []source.Source{kevFake(st)}
	if e := c.Run(context.Background(), false, 0); e != nil {
		t.Fatal(e)
	}
	first := count(t, st)
	if e := c.Run(context.Background(), false, 0); e != nil {
		t.Fatal(e)
	}
	if count(t, st) != first || first != 0 {
		t.Fatalf("events first=%d second=%d", first, count(t, st))
	}
}
func TestNewKEVEmitsKEVAndHighRiskEvents(t *testing.T) {
	st, c := setup(t)
	id := "CVE-2025-1234"
	c.Sources = []source.Source{fake{"kev", func(runCtx context.Context) error {
		ctx := runCtx
		_, e := st.UpsertCVE(ctx, store.CVE{ID: id})
		if e != nil {
			return e
		}
		_, e = st.UpsertKEV(ctx, store.KEV{CVEID: id})
		return e
	}, st}}
	if e := c.Run(context.Background(), false, 0); e != nil {
		t.Fatal(e)
	}
	if got := count(t, st); got != 0 {
		t.Fatalf("first run events=%d", got)
	}
	id = "CVE-2025-5678"
	if e := c.Run(context.Background(), false, 0); e != nil {
		t.Fatal(e)
	}
	var n int
	if e := st.DB.QueryRow("SELECT count(*) FROM events WHERE type IN ('kev_added','high_risk_added')").Scan(&n); e != nil || n != 2 {
		t.Fatalf("events=%d err=%v", n, e)
	}
}

func TestEXPExploitContributesToCVSSRisk(t *testing.T) {
	st, c := setup(t)
	const id = "CVE-2025-2345"
	c.Sources = []source.Source{fake{"exploit", func(runCtx context.Context) error {
		score := 10.0
		if _, err := st.UpsertCVE(runCtx, store.CVE{ID: id, CVSSScore: &score}); err != nil {
			return err
		}
		_, err := st.UpsertExploit(runCtx, store.Exploit{CVEID: id, Kind: "exp", Source: "fixture", URL: "https://example.test/exploit"})
		return err
	}, st}}
	if err := c.Run(context.Background(), false, 0); err != nil {
		t.Fatal(err)
	}
	var high int
	var reasons string
	if err := st.DB.QueryRow(`SELECT is_high_risk,reasons FROM risk WHERE cve_id=?`, id).Scan(&high, &reasons); err != nil {
		t.Fatal(err)
	}
	if high != 1 || reasons != `["cvss+poc"]` {
		t.Fatalf("high=%d reasons=%s", high, reasons)
	}
}

func TestManualRiskReasonIsAppliedDuringCollection(t *testing.T) {
	st, c := setup(t)
	const id = "CVE-2025-3456"
	c.Sources = []source.Source{fake{"manual", func(runCtx context.Context) error {
		ctx := runCtx
		if _, err := st.UpsertCVE(ctx, store.CVE{ID: id}); err != nil {
			return err
		}
		return st.SetManualRisk(ctx, id, "reviewed by administrator", nil, time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC))
	}, st}}
	if err := c.Run(context.Background(), false, 0); err != nil {
		t.Fatal(err)
	}
	var high int
	var reasons string
	if err := st.DB.QueryRow(`SELECT is_high_risk,reasons FROM risk WHERE cve_id=?`, id).Scan(&high, &reasons); err != nil {
		t.Fatal(err)
	}
	if high != 1 || reasons != `["manual"]` {
		t.Fatalf("high=%d reasons=%s", high, reasons)
	}
}

func TestFirstRunAfterFailedAttemptStillSuppressesEvents(t *testing.T) {
	st, c := setup(t)
	c.Sources = []source.Source{fake{"kev", func(runCtx context.Context) error { return errors.New("offline") }, st}}
	if err := c.Run(context.Background(), false, 0); err == nil {
		t.Fatal("expected source error")
	}
	c.Sources = []source.Source{kevFake(st)}
	if err := c.Run(context.Background(), false, 0); err != nil {
		t.Fatal(err)
	}
	if got := count(t, st); got != 0 {
		t.Fatalf("events=%d", got)
	}
}

func TestFailedPoCSourceDoesNotSuppressKEVEventsOnLaterCollect(t *testing.T) {
	st, c := setup(t)
	const id = "CVE-2025-8765"
	kevFetches := 0
	c.Sources = []source.Source{
		fake{"poc", func(runCtx context.Context) error { return errors.New("archive unavailable") }, st},
		fake{"kev", func(runCtx context.Context) error {
			kevFetches++
			if kevFetches < 2 {
				return nil
			}
			if _, err := st.UpsertCVE(runCtx, store.CVE{ID: id}); err != nil {
				return err
			}
			_, err := st.UpsertKEV(runCtx, store.KEV{CVEID: id})
			return err
		}, st},
	}
	if err := c.Run(context.Background(), false, 0); err == nil {
		t.Fatal("expected first collection to report the PoC failure")
	}
	if err := c.Run(context.Background(), false, 0); err == nil {
		t.Fatal("expected second collection to report the PoC failure")
	}
	var n int
	if err := st.DB.QueryRow(`SELECT count(*) FROM events WHERE cve_id=? AND type='kev_added'`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("kev_added events=%d, want 1", n)
	}
}

func TestSourceFailureDoesNotStopOtherSources(t *testing.T) {
	st, c := setup(t)
	c.Sources = []source.Source{fake{"broken", func(runCtx context.Context) error { return errors.New("broken") }, st}, kevFake(st)}
	if e := c.Run(context.Background(), false, 0); e == nil {
		t.Fatal("expected source error")
	}
	var n int
	if e := st.DB.QueryRow("SELECT count(*) FROM kev").Scan(&n); e != nil || n != 1 {
		t.Fatalf("kev=%d err=%v", n, e)
	}
}

func TestMalformedReferencesFailCollectionWithCVEContext(t *testing.T) {
	st, c := setup(t)
	const id = "CVE-2025-6789"
	c.Sources = []source.Source{fake{"malformed-references", func(runCtx context.Context) error {
		if _, err := st.UpsertCVE(runCtx, store.CVE{ID: id}); err != nil {
			return err
		}
		_, err := st.DB.Exec(`UPDATE cves SET "references"='not-json' WHERE id=?`, id)
		return err
	}, st}}
	err := c.Run(context.Background(), false, 0)
	if err == nil {
		t.Fatal("expected malformed references to fail collection")
	}
	if got := err.Error(); !strings.Contains(got, id) || !strings.Contains(got, "decode references") {
		t.Fatalf("error lacks CVE context: %v", err)
	}
	if got := count(t, st); got != 0 {
		t.Fatalf("events=%d after collection error", got)
	}
}

func TestRunTouchesOnlyChangedCVEAmongThousand(t *testing.T) {
	st, c := setup(t)
	ctx := context.Background()
	for i := 0; i < 1000; i++ {
		id := fmt.Sprintf("CVE-2025-%04d", i+1)
		if _, err := st.UpsertCVE(ctx, store.CVE{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	const target = "CVE-2025-0500"
	c.Sources = []source.Source{fake{"kev", func(runCtx context.Context) error {
		_, err := st.UpsertKEV(runCtx, store.KEV{CVEID: target})
		return err
	}, st}}
	if err := c.Run(ctx, false, 0); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := st.DB.QueryRow(`SELECT count(*) FROM risk`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("evaluated %d CVEs, want 1", n)
	}
}

func TestEPSSJumpTransitionOnlyOnceAcrossDailyPoints(t *testing.T) {
	h := []risk.EPSSPoint{{Score: .01, Date: "2026-01-01"}, {Score: .25, Date: "2026-01-02"}}
	if !epssJumpTransition(h) {
		t.Fatal("expected jump on day two")
	}
	h = append(h, risk.EPSSPoint{Score: .26, Date: "2026-01-03"})
	if epssJumpTransition(h) {
		t.Fatal("same jump emitted again on day three")
	}
	h = append(h, risk.EPSSPoint{Score: .27, Date: "2026-01-04"})
	if epssJumpTransition(h) {
		t.Fatal("same jump emitted again on day four")
	}
}
