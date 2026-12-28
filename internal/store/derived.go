package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"dune/internal/score"
	"dune/internal/search"
)

// dbtx is satisfied by *sql.DB and *sql.Tx.
type dbtx interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// EPSSCrossThreshold is the EPSS level whose crossing triggers "needs attention".
const EPSSCrossThreshold = 0.10

// Derived is the stored score row of a CVE.
type Derived struct {
	Score       int
	Components  []score.Component
	EPSS        *float64
	Activity    string
	KEVAdded    string
	ITWSeen     string
	ExploitSeen string
	EPSSCrossed string
}

type derivedFacts struct {
	in                        score.Input
	vendors, products, cwes   []string
	published, kevAdded       string
	lastEvent, itwEvent, xpEv string
	epss                      *float64
}

// distroSources are Linux distributions' advisory feeds. Their "no fix"
// (CSAF none_available / no_fix_planned) means the distribution will not
// patch its own package, often while upstream has fixed the bug, so it does
// not make the score's "no fix" true. Their "vendor fix" still counts.
const distroSources = `('redhat','redhat-vex','suse-vex','ubuntu-vex')`

func loadDerivedFacts(ctx context.Context, q dbtx, id string) (*derivedFacts, error) {
	var (
		cvss                         sql.NullFloat64
		refs, vendors, products, cwe string
		cnaVendors, cnaProducts      string
		published, kevAdded          string
		kevVendor, kevProduct        string
		kev, itw, exp, poc, pocHint  int
		nuclei, advFixed, pkgFixed   int
		advNoFix                     int
		ssvc                         sql.NullString
		epss, pct                    sql.NullFloat64
		lastEvent, itwEvent, xpEvent string
	)
	err := q.QueryRowContext(ctx, `SELECT c.cvss_score, c."references", c.vendors, c.products, c.cna_vendors, c.cna_products, c.cwe, COALESCE(c.published,''),
		k.cve_id IS NOT NULL, COALESCE(k.date_added,''), COALESCE(k.vendor_project,''), COALESCE(k.product,''),
		EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='itw'),
		EXISTS(SELECT 1 FROM exploits x WHERE x.cve_id=c.id AND lower(x.kind)='exp'),
		`+PoCExistsSQL("c.id")+`,
		EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='poc_hint'),
		EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='nuclei'),
		(SELECT g.value FROM signals g WHERE g.cve_id=c.id AND g.kind='ssvc' ORDER BY g.source LIMIT 1),
		EXISTS(SELECT 1 FROM advisories a WHERE a.cve_id=c.id AND (lower(a.status) LIKE '%fixed%' OR lower(a.status) LIKE '%vendor fix%')),
		EXISTS(SELECT 1 FROM advisories a WHERE a.cve_id=c.id AND lower(a.status) LIKE '%no fix%' AND a.source NOT IN `+distroSources+`),
		EXISTS(SELECT 1 FROM affected f WHERE f.cve_id=c.id AND f.fixed<>''),
		(SELECT e.score FROM epss e WHERE e.cve_id=c.id ORDER BY e.date DESC LIMIT 1),
		(SELECT e.percentile FROM epss e WHERE e.cve_id=c.id ORDER BY e.date DESC LIMIT 1),
		COALESCE((SELECT MAX(v.created_at) FROM events v WHERE v.cve_id=c.id AND v.type<>'new_cve'),''),
		COALESCE((SELECT MAX(v.created_at) FROM events v WHERE v.cve_id=c.id AND v.type='exploited_in_wild'),''),
		COALESCE((SELECT MAX(v.created_at) FROM events v WHERE v.cve_id=c.id AND v.type IN ('poc_published','exp_published')),'')
		FROM cves c LEFT JOIN kev k ON k.cve_id=c.id WHERE c.id=?`, id).Scan(&cvss, &refs, &vendors, &products, &cnaVendors, &cnaProducts, &cwe, &published,
		&kev, &kevAdded, &kevVendor, &kevProduct, &itw, &exp, &poc, &pocHint, &nuclei, &ssvc, &advFixed, &advNoFix, &pkgFixed, &epss, &pct, &lastEvent, &itwEvent, &xpEvent)
	if err != nil {
		return nil, err
	}
	f := &derivedFacts{published: published, kevAdded: kevAdded, lastEvent: lastEvent, itwEvent: itwEvent, xpEv: xpEvent}
	in := score.Input{KEV: kev != 0, ITW: itw != 0, Exploit: exp != 0, PoC: poc != 0 || pocHint != 0, Nuclei: nuclei != 0}
	if cvss.Valid {
		in.HasCVSS, in.CVSS = true, cvss.Float64
	}
	if epss.Valid {
		v := epss.Float64
		f.epss = &v
		in.HasEPSS, in.EPSS = true, v
		if pct.Valid {
			in.EPSSPercentile = pct.Float64
		}
	}
	if ssvc.Valid {
		var v struct {
			Exploitation string `json:"exploitation"`
			Automatable  string `json:"automatable"`
		}
		if json.Unmarshal([]byte(ssvc.String), &v) == nil {
			in.Automatable = strings.EqualFold(v.Automatable, "yes")
			if strings.EqualFold(v.Exploitation, "active") {
				in.ITW = true
			}
		}
	}
	var r []Reference
	if err = decode(refs, &r); err != nil {
		return nil, err
	}
	patch, vendorAdvisory := false, false
	for _, ref := range r {
		for _, t := range ref.Tags {
			switch t {
			case "Patch":
				patch = true
			case "Vendor Advisory":
				vendorAdvisory = true
			}
		}
	}
	// Strongest evidence first; no evidence is "unknown", not "no fix".
	// A distribution's "no fix" (distroSources) is not counted.
	switch {
	case patch || advFixed != 0 || pkgFixed != 0:
		in.Fix = score.FixAvailable
	case advNoFix != 0:
		in.Fix = score.FixNone
	case vendorAdvisory:
		in.Fix = score.FixLikely
	}
	f.in = in
	var list []string
	if err = decode(vendors, &list); err != nil {
		return nil, err
	}
	f.vendors = append(list, kevVendor)
	list = nil
	if err = decode(products, &list); err != nil {
		return nil, err
	}
	f.products = append(list, kevProduct)
	list = nil
	if err = decode(cnaVendors, &list); err != nil {
		return nil, err
	}
	f.vendors = append(f.vendors, list...)
	list = nil
	if err = decode(cnaProducts, &list); err != nil {
		return nil, err
	}
	f.products = append(f.products, list...)
	list = nil
	if err = decode(cwe, &list); err != nil {
		return nil, err
	}
	f.cwes = list
	return f, nil
}

// epssCrossed returns the date EPSS last rose to the threshold from below,
// provided it is still at or above it; "" otherwise.
func epssCrossed(ctx context.Context, q dbtx, id string) (string, error) {
	rows, err := q.QueryContext(ctx, `SELECT score,date FROM epss WHERE cve_id=? ORDER BY date DESC`, id)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	crossed, above := "", ""
	for rows.Next() {
		var s float64
		var d string
		if err = rows.Scan(&s, &d); err != nil {
			return "", err
		}
		if s >= EPSSCrossThreshold {
			above = d
			continue
		}
		crossed = above
		break
	}
	if err = rows.Err(); err != nil || crossed != "" {
		return crossed, err
	}
	rows.Close()
	// Every stored day is at or above the threshold: the day below it may
	// have been pruned (KeepEPSSHistory), so the date found earlier stands.
	err = q.QueryRowContext(ctx, `SELECT epss_crossed FROM scores WHERE cve_id=?`, id).Scan(&crossed)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return crossed, err
}

func computeDerived(ctx context.Context, q dbtx, id string) (*Derived, *derivedFacts, error) {
	f, err := loadDerivedFacts(ctx, q, id)
	if err != nil {
		return nil, nil, err
	}
	d := &Derived{EPSS: f.epss, KEVAdded: f.kevAdded, ITWSeen: f.itwEvent, ExploitSeen: f.xpEv}
	d.Score, d.Components = score.Score(f.in)
	d.Activity = maxString(f.published, f.kevAdded, f.lastEvent)
	if f.epss != nil && *f.epss >= EPSSCrossThreshold {
		if d.EPSSCrossed, err = epssCrossed(ctx, q, id); err != nil {
			return nil, nil, err
		}
	}
	return d, f, nil
}

func maxString(v ...string) string {
	m := ""
	for _, s := range v {
		if s > m {
			m = s
		}
	}
	return m
}

// RefreshDerived recomputes the score and the vendor/product/CWE index of one
// CVE. Pass the caller's transaction (nil uses the DB directly). Rows are only
// written when something changed.
func (s Store) RefreshDerived(ctx context.Context, tx *sql.Tx, id string, now time.Time) error {
	var q dbtx = s.DB
	if tx != nil {
		q = tx
	}
	d, f, err := computeDerived(ctx, q, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	comps, err := json.Marshal(d.Components)
	if err != nil {
		return err
	}
	if _, err = q.ExecContext(ctx, `INSERT INTO scores(cve_id,score,components,epss,activity,kev_added,itw_seen,exploit_seen,epss_crossed,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(cve_id) DO UPDATE SET score=excluded.score,components=excluded.components,epss=excluded.epss,activity=excluded.activity,kev_added=excluded.kev_added,itw_seen=excluded.itw_seen,exploit_seen=excluded.exploit_seen,epss_crossed=excluded.epss_crossed,updated_at=excluded.updated_at
		WHERE scores.score<>excluded.score OR scores.components<>excluded.components OR scores.epss IS NOT excluded.epss OR scores.activity<>excluded.activity OR scores.kev_added<>excluded.kev_added OR scores.itw_seen<>excluded.itw_seen OR scores.exploit_seen<>excluded.exploit_seen OR scores.epss_crossed<>excluded.epss_crossed`,
		id, d.Score, string(comps), d.EPSS, d.Activity, d.KEVAdded, d.ITWSeen, d.ExploitSeen, d.EPSSCrossed, now.UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	return syncIndex(ctx, q, id, f)
}

func indexEntries(f *derivedFacts) []string {
	set := map[string]bool{}
	add := func(kind string, values []string, norm func(string) string) {
		for _, v := range values {
			if n := norm(v); n != "" {
				set[kind+"\x00"+n] = true
			}
		}
	}
	add("vendor", f.vendors, search.NormName)
	add("product", f.products, search.NormName)
	add("vendor_key", f.vendors, search.Key)
	add("product_key", f.products, search.Key)
	add("cwe", f.cwes, func(v string) string {
		v = strings.ToUpper(strings.TrimSpace(v))
		if strings.HasPrefix(v, "CWE-") {
			return v
		}
		return ""
	})
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func syncIndex(ctx context.Context, q dbtx, id string, f *derivedFacts) error {
	want := indexEntries(f)
	rows, err := q.QueryContext(ctx, `SELECT kind,value FROM cve_index WHERE cve_id=? ORDER BY kind,value`, id)
	if err != nil {
		return err
	}
	var have []string
	for rows.Next() {
		var k, v string
		if err = rows.Scan(&k, &v); err != nil {
			rows.Close()
			return err
		}
		have = append(have, k+"\x00"+v)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	sort.Strings(have)
	if strings.Join(have, "\x01") == strings.Join(want, "\x01") {
		return nil
	}
	if _, err = q.ExecContext(ctx, `DELETE FROM cve_index WHERE cve_id=?`, id); err != nil {
		return err
	}
	for _, e := range want {
		k, v, _ := strings.Cut(e, "\x00")
		if _, err = q.ExecContext(ctx, `INSERT OR IGNORE INTO cve_index(kind,value,cve_id) VALUES(?,?,?)`, k, v, id); err != nil {
			return err
		}
	}
	return nil
}

// RescoreAll refreshes derived data for every CVE in chunks of chunk CVEs,
// one transaction per chunk. progress (optional) gets the running count.
func (s Store) RescoreAll(ctx context.Context, chunk int, now time.Time, progress func(int)) (int, error) {
	if chunk <= 0 {
		chunk = 1000
	}
	after, done := "", 0
	for {
		ids, err := s.idsAfter(ctx, after, chunk)
		if err != nil {
			return done, err
		}
		if len(ids) == 0 {
			return done, nil
		}
		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			return done, err
		}
		for _, id := range ids {
			if err = s.RefreshDerived(ctx, tx, id, now); err != nil {
				tx.Rollback()
				return done, err
			}
		}
		if err = tx.Commit(); err != nil {
			return done, err
		}
		done += len(ids)
		after = ids[len(ids)-1]
		if progress != nil {
			progress(done)
		}
	}
}

func (s Store) idsAfter(ctx context.Context, after string, limit int) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM cves WHERE id>? ORDER BY id LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// GetScore returns the stored score of a CVE, computing it on the fly (without
// storing it) when the CVE has not been scored yet.
func (s Store) GetScore(ctx context.Context, id string) (*Derived, error) {
	var d Derived
	var comps string
	var epss sql.NullFloat64
	err := s.DB.QueryRowContext(ctx, `SELECT score,components,epss,activity,kev_added,itw_seen,exploit_seen,epss_crossed FROM scores WHERE cve_id=?`, id).Scan(&d.Score, &comps, &epss, &d.Activity, &d.KEVAdded, &d.ITWSeen, &d.ExploitSeen, &d.EPSSCrossed)
	if errors.Is(err, sql.ErrNoRows) {
		live, _, err := computeDerived(ctx, s.DB, id)
		return live, err
	}
	if err != nil {
		return nil, err
	}
	if epss.Valid {
		v := epss.Float64
		d.EPSS = &v
	}
	if err = decode(comps, &d.Components); err != nil {
		return nil, err
	}
	return &d, nil
}

func noComponents() []score.Component { return []score.Component{} }
