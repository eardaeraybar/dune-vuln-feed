// Package collect coordinates fact sources, risk evaluation, and change events.
package collect

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"dune/internal/risk"
	"dune/internal/source"
	"dune/internal/store"
)

type Collector struct {
	Store   store.Store
	Sources []source.Source
	Now     func() time.Time
}

func (c Collector) Run(ctx context.Context, backfill bool, days int) error {
	return c.RunSources(ctx, backfill, days, nil)
}

// RunSources runs only sources whose names are in names. A nil names slice runs all sources.
func (c Collector) RunSources(ctx context.Context, backfill bool, days int, names []string) error {
	if len(names) > 0 {
		wanted := make(map[string]bool, len(names))
		for _, name := range names {
			wanted[name] = true
		}
		selected := c.Sources[:0:0]
		for _, s := range c.Sources {
			if wanted[s.Name()] {
				selected = append(selected, s)
			}
		}
		c.Sources = selected
	}
	if len(c.Sources) == 0 {
		return fmt.Errorf("no sources selected")
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	started := now().UTC()
	since := time.Time{}
	var nvdStart string
	if err := c.Store.DB.QueryRowContext(ctx, `SELECT started_at FROM source_runs WHERE source='nvd' AND status='success' ORDER BY id DESC LIMIT 1`).Scan(&nvdStart); err == nil {
		since, _ = time.Parse(time.RFC3339Nano, nvdStart)
	} else if err != sql.ErrNoRows {
		return err
	}
	if backfill {
		if days <= 0 {
			return fmt.Errorf("days must be positive")
		}
		since = started.AddDate(0, 0, -days)
	}
	before, err := snapshot(ctx, c.Store.DB)
	if err != nil {
		return err
	}
	var failures []error
	// A source's first successful ingestion establishes its baseline. In the
	// initial collection this prevents a full-feed import from looking like a
	// stream of newly discovered changes.
	firstRun := make(map[string]bool, len(c.Sources))
	for _, s := range c.Sources {
		var found int
		err := c.Store.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM source_runs WHERE source=? AND status='success')`, s.Name()).Scan(&found)
		if err != nil {
			return err
		}
		firstRun[s.Name()] = found == 0
	}
	for _, s := range c.Sources {
		at := since
		if s.Name() != "nvd" {
			at = time.Time{}
		}
		if err := s.Fetch(ctx, at); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", s.Name(), err))
		}
	}
	ids, err := touchedIDs(ctx, c.Store.DB, started)
	if err != nil {
		return err
	}
	after, err := snapshotTouched(ctx, c.Store.DB, started)
	if err != nil {
		return err
	}
	touched := make([]string, 0, len(ids))
	var rescore []string
	for _, id := range ids {
		facts, ok := after[id]
		if !ok {
			continue
		}
		if old, exists := before[id]; !exists || old != facts {
			touched = append(touched, id)
		} else {
			// Risk facts are unchanged, but the score and the vendor/product
			// index also use advisories, SSVC, affected packages and products.
			rescore = append(rescore, id)
		}
	}
	baselined, err := baselines(ctx, c.Store.DB, started)
	if err != nil {
		return err
	}
	for _, id := range touched {
		if err := c.evaluate(ctx, id, before[id], after[id], backfill, withBaselines(firstRun, baselined[id]), started); err != nil {
			failures = append(failures, fmt.Errorf("evaluate %s: %w", id, err))
		}
	}
	if err := c.refreshScores(ctx, rescore, started); err != nil {
		failures = append(failures, fmt.Errorf("score: %w", err))
	}
	if len(failures) > 0 {
		return fmt.Errorf("collection completed with errors: %v", failures)
	}
	return nil
}

// refreshScores recomputes derived data for ids, 500 per transaction.
func (c Collector) refreshScores(ctx context.Context, ids []string, at time.Time) error {
	for len(ids) > 0 {
		n := min(len(ids), 500)
		tx, err := c.Store.DB.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		for _, id := range ids[:n] {
			if err = c.Store.RefreshDerived(ctx, tx, id, at); err != nil {
				tx.Rollback()
				return fmt.Errorf("%s: %w", id, err)
			}
		}
		if err = tx.Commit(); err != nil {
			return err
		}
		ids = ids[n:]
	}
	return nil
}

// baselines returns, per CVE, the row sources that marked their rows of this
// collection as a first look (Store.MarkBaseline).
func baselines(ctx context.Context, db *sql.DB, started time.Time) (map[string][]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT b.cve_id,b.source FROM baselines b JOIN source_runs r ON r.id=b.run_id WHERE r.started_at>=?`, started.Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var id, src string
		if err = rows.Scan(&id, &src); err != nil {
			return nil, err
		}
		out[id] = append(out[id], src)
	}
	return out, rows.Err()
}

// withBaselines treats the runs behind baselined row sources as first runs
// for one CVE, so their rows raise no change events for it.
func withBaselines(firstRun map[string]bool, sources []string) map[string]bool {
	if len(sources) == 0 {
		return firstRun
	}
	out := make(map[string]bool, len(firstRun)+len(sources))
	for k, v := range firstRun {
		out[k] = v
	}
	for _, s := range sources {
		if n, ok := runName[s]; ok {
			s = n
		}
		out[s] = true
	}
	return out
}

func touchedIDs(ctx context.Context, db *sql.DB, started time.Time) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT t.cve_id FROM touched_cves t JOIN source_runs r ON r.id=t.run_id WHERE r.started_at>=? ORDER BY t.cve_id`, started.Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

type facts struct {
	exists             bool
	kev                int
	epss, cvss         float64
	cvssPresent        bool
	epssDate           string
	exploits, poc, exp int
	patch              bool
	manualReason       string
	itw, nuclei        int
	// pocHint: CISA's SSVC says a PoC exists. repo: a GitHub PoC repo is
	// known, counted or not (see store.PoCExistsSQL).
	pocHint, repo bool
	// named: the CVE has vendor or product names (NVD or CNA), so vendor
	// and product alerts can match it.
	named bool
}

func snapshot(ctx context.Context, db *sql.DB) (map[string]facts, error) {
	return snapshotQuery(ctx, db, `SELECT c.id, c.cvss_score, c."references", EXISTS(SELECT 1 FROM kev k WHERE k.cve_id=c.id), COALESCE((SELECT score FROM epss e WHERE e.cve_id=c.id ORDER BY date DESC LIMIT 1),0), COALESCE((SELECT date FROM epss e WHERE e.cve_id=c.id ORDER BY date DESC LIMIT 1),''), `+store.ExploitExistsSQL("c.id")+`, `+store.PoCExistsSQL("c.id")+`, EXISTS(SELECT 1 FROM exploits x WHERE x.cve_id=c.id AND x.kind='exp'), COALESCE((SELECT reason FROM manual_risk m WHERE m.cve_id=c.id),''), EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='itw'), EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='nuclei'), EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='poc_hint'), EXISTS(SELECT 1 FROM exploits x WHERE x.cve_id=c.id AND x.kind='poc' AND x.source='github'), (c.vendors<>'[]' OR c.products<>'[]' OR c.cna_vendors<>'[]' OR c.cna_products<>'[]') FROM cves c`, nil)
}
func snapshotTouched(ctx context.Context, db *sql.DB, started time.Time) (map[string]facts, error) {
	query := `SELECT c.id, c.cvss_score, c."references", EXISTS(SELECT 1 FROM kev k WHERE k.cve_id=c.id), COALESCE((SELECT score FROM epss e WHERE e.cve_id=c.id ORDER BY date DESC LIMIT 1),0), COALESCE((SELECT date FROM epss e WHERE e.cve_id=c.id ORDER BY date DESC LIMIT 1),''), ` + store.ExploitExistsSQL("c.id") + `, ` + store.PoCExistsSQL("c.id") + `, EXISTS(SELECT 1 FROM exploits x WHERE x.cve_id=c.id AND x.kind='exp'), COALESCE((SELECT reason FROM manual_risk m WHERE m.cve_id=c.id),''), EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='itw'), EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='nuclei'), EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='poc_hint'), EXISTS(SELECT 1 FROM exploits x WHERE x.cve_id=c.id AND x.kind='poc' AND x.source='github'), (c.vendors<>'[]' OR c.products<>'[]' OR c.cna_vendors<>'[]' OR c.cna_products<>'[]') FROM cves c WHERE c.id IN (SELECT t.cve_id FROM source_runs r JOIN touched_cves t ON t.run_id=r.id WHERE r.started_at>=?)`
	return snapshotQuery(ctx, db, query, []any{started.Format(time.RFC3339Nano)})
}

func snapshotQuery(ctx context.Context, db *sql.DB, query string, args []any) (map[string]facts, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]facts{}
	for rows.Next() {
		var id string
		var cv sql.NullFloat64
		var refs string
		var f facts
		if err = rows.Scan(&id, &cv, &refs, &f.kev, &f.epss, &f.epssDate, &f.exploits, &f.poc, &f.exp, &f.manualReason, &f.itw, &f.nuclei, &f.pocHint, &f.repo, &f.named); err != nil {
			return nil, err
		}
		if cv.Valid {
			f.cvss = cv.Float64
			f.cvssPresent = true
		}
		f.exists = true
		f.patch, err = hasPatch(refs)
		if err != nil {
			return nil, fmt.Errorf("decode references for %s: %w", id, err)
		}
		out[id] = f
	}
	return out, rows.Err()
}
func hasPatch(raw string) (bool, error) {
	var refs []store.Reference
	if err := json.Unmarshal([]byte(raw), &refs); err != nil {
		return false, err
	}
	for _, r := range refs {
		for _, t := range r.Tags {
			if t == "Patch" {
				return true, nil
			}
		}
	}
	return false, nil
}

func (c Collector) evaluate(ctx context.Context, id string, old, new facts, backfill bool, firstRun map[string]bool, at time.Time) error {
	db := c.Store.DB
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var kev int
	var score sql.NullFloat64
	var cvss sql.NullFloat64
	var manual int
	var manualReason string
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM kev WHERE cve_id=?), (SELECT score FROM epss WHERE cve_id=? ORDER BY date DESC LIMIT 1), cvss_score, EXISTS(SELECT 1 FROM manual_risk WHERE cve_id=?), COALESCE((SELECT reason FROM manual_risk WHERE cve_id=?),'') FROM cves WHERE id=?`, id, id, id, id, id).Scan(&kev, &score, &cvss, &manual, &manualReason); err != nil {
		return err
	}
	var oldHigh int
	err = tx.QueryRowContext(ctx, "SELECT is_high_risk FROM risk WHERE cve_id=?", id).Scan(&oldHigh)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	var poc, exp, pocHint int
	if err = tx.QueryRowContext(ctx, "SELECT "+store.PoCExistsSQL("c.id")+", EXISTS(SELECT 1 FROM exploits WHERE cve_id=c.id AND kind='exp'), EXISTS(SELECT 1 FROM signals WHERE cve_id=c.id AND kind='poc_hint') FROM cves c WHERE c.id=?", id).Scan(&poc, &exp, &pocHint); err != nil {
		return err
	}
	itwSources, err := column(ctx, tx, "SELECT source FROM signals WHERE cve_id=? AND kind='itw' ORDER BY source", id)
	if err != nil {
		return err
	}
	var cvssScore float64
	if cvss.Valid {
		cvssScore = cvss.Float64
	}
	eps := 0.0
	if score.Valid {
		eps = score.Float64
	}
	high, reasons := risk.Evaluate(risk.Input{KEV: kev != 0, EPSS: eps, CVSS: cvssScore, HasExploit: poc != 0 || exp != 0 || pocHint != 0, Manual: manual != 0, ManualReason: manualReason, ITW: itwSources}, risk.Config{})
	since := at.UTC().Format(time.RFC3339Nano)
	if oldHigh != 0 {
		if err = tx.QueryRowContext(ctx, "SELECT since FROM risk WHERE cve_id=?", id).Scan(&since); err != nil {
			return err
		}
	}
	if _, err = c.Store.SetRisk(ctx, store.Risk{CVEID: id, High: high, Reasons: reasons, Since: since}, tx); err != nil {
		return err
	}
	allExploitSources, err := column(ctx, tx, "SELECT DISTINCT source FROM exploits WHERE cve_id=? AND kind IN ('poc','exp') UNION SELECT source FROM signals WHERE cve_id=? AND kind='poc_hint'", id, id)
	if err != nil {
		return err
	}
	if !backfill {
		emit := func(kind string, payload any) error {
			b, _ := json.Marshal(payload)
			_, e := tx.ExecContext(ctx, "INSERT INTO events(cve_id,type,payload,created_at) VALUES(?,?,?,?)", id, kind, string(b), at.UTC().Format(time.RFC3339Nano))
			return e
		}
		if oldHigh == 0 && high && !highRiskOnlyFromFirstRun(reasons, firstRun, allExploitSources) {
			if err = emit("high_risk_added", map[string]any{"reasons": reasons}); err != nil {
				return err
			}
		}
		if !firstRun["kev"] && old.kev == 0 && new.kev != 0 {
			if err = emit("kev_added", map[string]any{}); err != nil {
				return err
			}
		}
		pocSources, err := column(ctx, tx, "SELECT DISTINCT source FROM exploits WHERE cve_id=? AND kind='poc' UNION SELECT source FROM signals WHERE cve_id=? AND kind='poc_hint'", id, id)
		if err != nil {
			return err
		}
		expSources, err := column(ctx, tx, "SELECT DISTINCT source FROM exploits WHERE cve_id=? AND kind='exp'", id)
		if err != nil {
			return err
		}
		if old.exists && old.poc == 0 && new.poc != 0 && established(newPoCSources(pocSources, old, new), firstRun) {
			if err = emit("poc_published", map[string]any{"confidence": pocConfidence(pocSources)}); err != nil {
				return err
			}
		}
		if old.exists && old.exp == 0 && new.exp != 0 && established(expSources, firstRun) {
			if err = emit("exp_published", map[string]any{}); err != nil {
				return err
			}
		}
		var hist []risk.EPSSPoint
		rows, e := tx.QueryContext(ctx, "SELECT score,date FROM epss WHERE cve_id=? ORDER BY date", id)
		if e != nil {
			return e
		}
		for rows.Next() {
			var p risk.EPSSPoint
			if e = rows.Scan(&p.Score, &p.Date); e != nil {
				rows.Close()
				return e
			}
			hist = append(hist, p)
		}
		if e = rows.Err(); e != nil {
			rows.Close()
			return e
		}
		rows.Close()
		if !firstRun["epss"] && epssJumpTransition(hist) {
			// The jump belongs to the latest EPSS day, stored in the payload:
			// a CVE re-evaluated later (another source touched it) must not
			// repeat it, but a new jump on a later EPSS day is news even when
			// the previous one was written late (collector lag, backfill).
			// Events written before "day" existed fall back to created_at.
			day := hist[len(hist)-1].Date
			var dup int
			if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM events WHERE cve_id=? AND type='epss_jump' AND COALESCE(json_extract(payload,'$.day'),created_at)>=?)", id, day).Scan(&dup); err != nil {
				return err
			}
			if dup == 0 {
				if err = emit("epss_jump", map[string]any{"score": eps, "day": day}); err != nil {
					return err
				}
			}
		}
		// A KEV entry already says "exploited": for a CVE that was in KEV
		// before, another exploitation report is old news, and for one that
		// joins KEV now, kev_added above is the notification.
		if old.itw == 0 && new.itw != 0 && new.kev == 0 && established(itwSources, firstRun) {
			if err = emit("exploited_in_wild", map[string]any{"sources": itwSources}); err != nil {
				return err
			}
		}
		if !firstRun["nvd"] && old.exists && old.cvssPresent && new.cvssPresent && abs(old.cvss-new.cvss) >= 0.1 {
			if err = emit("cvss_changed", map[string]any{"old": old.cvss, "new": new.cvss}); err != nil {
				return err
			}
		}
		// NVD tags references as it analyses CVEs, so "patch" appears on
		// hundreds of CVEs per hour; it is only news for high-risk ones.
		if high && !firstRun["nvd"] && old.exists && !old.patch && new.patch {
			if err = emit("patch_available", map[string]any{}); err != nil {
				return err
			}
		}
		// "New CVE": once, when a recently published CVE first gets vendor
		// or product names (NVD often has none on day one; CVE.org's CNA
		// list may come in a later run), so that product alerts can match.
		if !old.named && new.named {
			fresh, err := newCVE(ctx, tx, id, at, firstRun)
			if err != nil {
				return err
			}
			if fresh {
				if err = emit("new_cve", map[string]any{}); err != nil {
					return err
				}
			}
		}
	}
	// Score last, so it sees the events emitted above.
	if err = c.Store.RefreshDerived(ctx, tx, id, at); err != nil {
		return err
	}
	return tx.Commit()
}

// NewCVEWindowDays bounds "new": a CVE published longer ago than this that
// only now gets vendor names (or enters the database) is not news.
const NewCVEWindowDays = 30

// newCVE reports whether a CVE that just got vendor/product names should be
// announced: published within the window, not rejected, not announced
// before, and brought in by a source that is past its first (baseline) run.
func newCVE(ctx context.Context, tx *sql.Tx, id string, at time.Time, firstRun map[string]bool) (bool, error) {
	var published string
	var rejected, seen int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(published,''), rejected, EXISTS(SELECT 1 FROM events WHERE cve_id=? AND type='new_cve') FROM cves WHERE id=?`, id, id).Scan(&published, &rejected, &seen); err != nil {
		return false, err
	}
	if rejected != 0 || seen != 0 || len(published) < 10 || published[:10] < at.AddDate(0, 0, -NewCVEWindowDays).UTC().Format("2006-01-02") {
		return false, nil
	}
	sources, err := column(ctx, tx, `SELECT DISTINCT r.source FROM touched_cves t JOIN source_runs r ON r.id=t.run_id WHERE t.cve_id=? AND r.started_at>=?`, id, at.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return false, err
	}
	return established(sources, firstRun), nil
}

func abs(v float64) float64 {
	if v < 0 {
		return -v
	}
	return v
}

func highRiskOnlyFromFirstRun(reasons []string, firstRun map[string]bool, exploitSources []string) bool {
	if len(reasons) == 0 {
		return false
	}
	for _, reason := range reasons {
		switch reason {
		case "kev":
			if !firstRun["kev"] {
				return false
			}
		case "epss":
			if !firstRun["epss"] {
				return false
			}
		case "cvss+poc":
			if !firstRun["nvd"] && established(exploitSources, firstRun) {
				return false
			}
		case "p0itw", "euvd":
			if !firstRun[reason] {
				return false
			}
		case "enisa", "circl":
			// Both catalogs come from the circl run.
			if !firstRun["circl"] {
				return false
			}
		case "msrc":
			// Microsoft's exploited flag now comes from its CSAF feed.
			if !firstRun["csaf"] {
				return false
			}
		case "vendor":
			if !firstRun["psirt"] {
				return false
			}
		case "ssvc":
			if !firstRun["cveorg"] {
				return false
			}
		case "manual":
			return false
		default:
			return false
		}
	}
	return true
}

// runName maps a row's source column to the source run that writes it.
var runName = map[string]string{"github": "poc", "vulnrichment": "cveorg", "pan": "psirt", "fortinet": "psirt", "cisco": "psirt", "msrc": "csaf", "enisa": "circl"}

// newPoCSources drops the sources that were already there when the PoC did
// not count yet. A CVE-named repo counts only together with CISA's hint, so
// whichever of the two came second decides whether this is news.
func newPoCSources(sources []string, old, new facts) []string {
	var skip string
	switch {
	case old.pocHint:
		skip = "vulnrichment"
	case old.repo && new.pocHint:
		skip = "github"
	}
	out := make([]string, 0, len(sources))
	for _, s := range sources {
		if s != skip {
			out = append(out, s)
		}
	}
	return out
}

// established reports whether any of the sources has finished a run before
// this collection, so its rows are news rather than a first import.
// pocConfidence is "verified" when a reviewed source (Metasploit, CISA's
// SSVC "poc" hint) backs the PoC, and "unverified" when only GitHub
// repositories do: anyone can publish one, and it may be fake or malicious.
func pocConfidence(sources []string) string {
	for _, s := range sources {
		if s != "github" {
			return "verified"
		}
	}
	return "unverified"
}

func established(sources []string, firstRun map[string]bool) bool {
	for _, s := range sources {
		name := s
		if n, ok := runName[s]; ok {
			name = n
		}
		if !firstRun[name] {
			return true
		}
	}
	return false
}

func column(ctx context.Context, tx *sql.Tx, q string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err = rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// epssJumpTransition is true only when adding the newest point creates a jump.
func epssJumpTransition(history []risk.EPSSPoint) bool {
	return len(history) > 0 && risk.EPSSJump(history, risk.Config{}) && !risk.EPSSJump(history[:len(history)-1], risk.Config{})
}
