// Package store contains typed persistence operations for Dune data.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"dune/internal/score"
	"dune/internal/search"
	"dune/internal/tz"
)

type runIDKey struct{}

func WithRunID(ctx context.Context, id int64) context.Context {
	return context.WithValue(ctx, runIDKey{}, id)
}

func (s Store) Touch(ctx context.Context, tx *sql.Tx, runID int64, cveID string) error {
	if runID == 0 {
		return nil
	}
	// The CVE row must already exist (callers write it in the same transaction);
	// the foreign key turns a missing row into an error instead of a silent stub.
	_, err := s.executor([]*sql.Tx{tx}).ExecContext(ctx, `INSERT OR IGNORE INTO touched_cves(run_id,cve_id) VALUES(?,?)`, runID, cveID)
	return err
}

func (s Store) touch(ctx context.Context, tx []*sql.Tx, cveID string) error {
	id, _ := ctx.Value(runIDKey{}).(int64)
	return s.Touch(ctx, firstTx(tx), id, cveID)
}

// RunID returns the source run id carried by ctx (0 outside a run).
func RunID(ctx context.Context) int64 {
	id, _ := ctx.Value(runIDKey{}).(int64)
	return id
}

// MarkBaseline records that source's rows for cveID in the current run are a
// first import (backfill), not news; the collector emits no change events for
// them. Outside a source run it does nothing.
func (s Store) MarkBaseline(ctx context.Context, tx *sql.Tx, cveID, source string) error {
	id := RunID(ctx)
	if id == 0 {
		return nil
	}
	_, err := s.executor([]*sql.Tx{tx}).ExecContext(ctx, `INSERT OR IGNORE INTO baselines(run_id,cve_id,source) VALUES(?,?,?)`, id, cveID, source)
	return err
}

func firstTx(tx []*sql.Tx) *sql.Tx {
	if len(tx) > 0 {
		return tx[0]
	}
	return nil
}

type Store struct{ DB *sql.DB }

var cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

func ValidCVEID(id string) bool { return cveIDPattern.MatchString(id) }

type queryExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s Store) executor(tx []*sql.Tx) queryExecer {
	if len(tx) > 0 && tx[0] != nil {
		return tx[0]
	}
	return s.DB
}

type CVE struct {
	ID           string      `json:"id"`
	Title        string      `json:"title"`
	Description  string      `json:"description"`
	Published    string      `json:"published,omitempty"`
	LastModified string      `json:"last_modified,omitempty"`
	CVSSScore    *float64    `json:"cvss_score,omitempty"`
	CVSSVector   string      `json:"cvss_vector,omitempty"`
	CVSSVersion  string      `json:"cvss_version,omitempty"`
	Severity     string      `json:"severity,omitempty"`
	CWE          []string    `json:"cwe"`
	Vendors      []string    `json:"vendors"`
	Products     []string    `json:"products"`
	References   []Reference `json:"references"`
	// CNAVendors and CNAProducts are the CVE.org record's affected list, kept
	// apart from NVD's CPE-derived Vendors and Products (read-only here).
	CNAVendors  []string `json:"-"`
	CNAProducts []string `json:"-"`
}
type Reference struct {
	URL  string   `json:"url"`
	Tags []string `json:"tags,omitempty"`
}
type KEV struct {
	CVEID           string `json:"-"`
	Name            string `json:"name,omitempty"`
	DateAdded       string `json:"date_added,omitempty"`
	DueDate         string `json:"due_date,omitempty"`
	VendorProject   string `json:"vendor_project,omitempty"`
	Product         string `json:"product,omitempty"`
	KnownRansomware string `json:"known_ransomware,omitempty"`
	Notes           string `json:"notes,omitempty"`
}
type EPSS struct {
	CVEID      string   `json:"-"`
	Score      float64  `json:"score"`
	Percentile *float64 `json:"percentile,omitempty"`
	Date       string   `json:"date"`
}
type Exploit struct {
	CVEID       string `json:"-"`
	Kind        string `json:"kind"` // poc | exp | ref (related repo, not an exploit)
	Source      string `json:"source"`
	URL         string `json:"url"`
	FirstSeen   string `json:"first_seen"`
	Published   string `json:"published,omitempty"` // GitHub only: when the repo was created
	Description string `json:"description,omitempty"`
	Grade       string `json:"grade,omitempty"` // GitHub only: exploit | candidate
}

// Verified reports whether the exploit comes from a reviewed source rather
// than an arbitrary GitHub repository.
func (x Exploit) Verified() bool { return x.Source != "github" }

// PoCExistsSQL is the SQL condition "the CVE in column cve has a public PoC
// worth counting": any non-GitHub PoC, a GitHub repo that calls itself an
// exploit, or a CVE-named GitHub repo that CISA's SSVC "poc" hint backs up.
// Related repos (kind 'ref': scanners, mitigations) never count.
func PoCExistsSQL(cve string) string {
	return `EXISTS(SELECT 1 FROM exploits px WHERE px.cve_id=` + cve + ` AND px.kind='poc' AND (px.source<>'github' OR px.grade<>'candidate' OR EXISTS(SELECT 1 FROM signals pg WHERE pg.cve_id=` + cve + ` AND pg.kind='poc_hint')))`
}

// ExploitExistsSQL is PoCExistsSQL or a weaponised exploit (kind 'exp').
func ExploitExistsSQL(cve string) string {
	return `(EXISTS(SELECT 1 FROM exploits ex WHERE ex.cve_id=` + cve + ` AND ex.kind='exp') OR ` + PoCExistsSQL(cve) + `)`
}

type Risk struct {
	CVEID   string   `json:"-"`
	High    bool     `json:"high_risk"`
	Reasons []string `json:"reasons"`
	Since   string   `json:"since,omitempty"`
}
type Event struct {
	ID        int64  `json:"id"`
	CVEID     string `json:"cve_id"`
	Type      string `json:"type"`
	Payload   string `json:"-"`
	CreatedAt string `json:"created_at"`
}
type Run struct {
	ID                                    int64
	Source, StartedAt, FinishedAt, Status string
	Error                                 string
	Records                               int
}

type Change[T any] struct {
	Changed  bool
	Old, New *T
}

func (s Store) UpsertCVE(ctx context.Context, v CVE, tx ...*sql.Tx) (Change[CVE], error) {
	if !ValidCVEID(v.ID) {
		return Change[CVE]{}, errors.New("invalid CVE id")
	}
	x := s.executor(tx)
	old, err := getCVE(ctx, x, v.ID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Change[CVE]{}, err
	}
	if old != nil {
		// A stub (KEV/EPSS/PoC created the row, often for a years-old CVE)
		// gets its NVD record for the first time: NVD's first look at it
		// (references tagged "Patch", CVSS) is a baseline, not news.
		var stub int
		if err = x.QueryRowContext(ctx, `SELECT needs_nvd FROM cves WHERE id=?`, v.ID).Scan(&stub); err != nil {
			return Change[CVE]{}, err
		}
		if stub != 0 {
			if err = s.MarkBaseline(ctx, firstTx(tx), v.ID, "nvd"); err != nil {
				return Change[CVE]{}, err
			}
		}
	}
	if old != nil && equal(*old, v) {
		// UpsertCVE is only called with full NVD records: the CVE no longer
		// needs an NVD lookup even when nothing else changed.
		if _, err = x.ExecContext(ctx, `UPDATE cves SET needs_nvd=0 WHERE id=? AND needs_nvd<>0`, v.ID); err != nil {
			return Change[CVE]{}, err
		}
		return Change[CVE]{Old: old, New: &v}, nil
	}
	cwe, err := jsonText(v.CWE)
	if err != nil {
		return Change[CVE]{}, err
	}
	vendors, err := jsonText(v.Vendors)
	if err != nil {
		return Change[CVE]{}, err
	}
	products, err := jsonText(v.Products)
	if err != nil {
		return Change[CVE]{}, err
	}
	refs, err := jsonText(v.References)
	if err != nil {
		return Change[CVE]{}, err
	}
	_, err = x.ExecContext(ctx, `INSERT INTO cves(id,title,description,published,last_modified,cvss_score,cvss_vector,cvss_version,severity,cwe,vendors,products,"references",needs_nvd) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0) ON CONFLICT(id) DO UPDATE SET needs_nvd=0,title=excluded.title,description=excluded.description,published=excluded.published,last_modified=excluded.last_modified,cvss_score=excluded.cvss_score,cvss_vector=excluded.cvss_vector,cvss_version=excluded.cvss_version,severity=excluded.severity,cwe=excluded.cwe,vendors=excluded.vendors,products=excluded.products,"references"=excluded."references"`, v.ID, v.Title, v.Description, null(v.Published), null(v.LastModified), v.CVSSScore, null(v.CVSSVector), null(v.CVSSVersion), null(v.Severity), cwe, vendors, products, refs)
	if err != nil {
		return Change[CVE]{}, err
	}
	if err = s.touch(ctx, tx, v.ID); err != nil {
		return Change[CVE]{}, err
	}
	return Change[CVE]{Changed: true, Old: old, New: &v}, nil
}

func (s Store) GetCVE(ctx context.Context, id string) (*CVE, error) {
	return getCVE(ctx, s.DB, id)
}

// EnsureCVE inserts a stub only when no source has created the CVE yet.
func (s Store) EnsureCVE(ctx context.Context, tx *sql.Tx, id, title string) error {
	if !ValidCVEID(id) {
		return errors.New("invalid CVE id")
	}
	x := s.executor([]*sql.Tx{tx})
	_, err := x.ExecContext(ctx, `INSERT INTO cves(id,title,needs_nvd) VALUES(?,?,1) ON CONFLICT(id) DO NOTHING`, id, stubTitle(id, title))
	return err
}

func getCVE(ctx context.Context, q queryExecer, id string) (*CVE, error) {
	v := CVE{ID: id}
	var published, modified, vector, version, severity sql.NullString
	var score sql.NullFloat64
	var cwe, vendors, products, cnaVendors, cnaProducts, refs string
	err := q.QueryRowContext(ctx, `SELECT title,description,published,last_modified,cvss_score,cvss_vector,cvss_version,severity,cwe,vendors,products,cna_vendors,cna_products,"references" FROM cves WHERE id=?`, id).Scan(&v.Title, &v.Description, &published, &modified, &score, &vector, &version, &severity, &cwe, &vendors, &products, &cnaVendors, &cnaProducts, &refs)
	if err != nil {
		return nil, err
	}
	v.Published = published.String
	v.LastModified = modified.String
	v.CVSSVector = vector.String
	v.CVSSVersion = version.String
	v.Severity = severity.String
	if score.Valid {
		x := score.Float64
		v.CVSSScore = &x
	}
	if err = decode(cwe, &v.CWE); err != nil {
		return nil, err
	}
	if err = decode(vendors, &v.Vendors); err != nil {
		return nil, err
	}
	if err = decode(products, &v.Products); err != nil {
		return nil, err
	}
	if err = decode(cnaVendors, &v.CNAVendors); err != nil {
		return nil, err
	}
	if err = decode(cnaProducts, &v.CNAProducts); err != nil {
		return nil, err
	}
	if err = decode(refs, &v.References); err != nil {
		return nil, err
	}
	return &v, nil
}

func (s Store) UpsertKEV(ctx context.Context, v KEV, tx ...*sql.Tx) (Change[KEV], error) {
	if !ValidCVEID(v.CVEID) {
		return Change[KEV]{}, errors.New("invalid CVE id")
	}
	x := s.executor(tx)
	old := new(KEV)
	err := x.QueryRowContext(ctx, `SELECT cve_id,COALESCE(name,''),COALESCE(date_added,''),COALESCE(due_date,''),COALESCE(vendor_project,''),COALESCE(product,''),COALESCE(known_ransomware,''),COALESCE(notes,'') FROM kev WHERE cve_id=?`, v.CVEID).Scan(&old.CVEID, &old.Name, &old.DateAdded, &old.DueDate, &old.VendorProject, &old.Product, &old.KnownRansomware, &old.Notes)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Change[KEV]{}, err
	}
	if errors.Is(err, sql.ErrNoRows) {
		old = nil
	}
	if old != nil && *old == v {
		return Change[KEV]{Old: old, New: &v}, nil
	}
	_, err = x.ExecContext(ctx, `INSERT INTO kev(cve_id,name,date_added,due_date,vendor_project,product,known_ransomware,notes) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET name=excluded.name,date_added=excluded.date_added,due_date=excluded.due_date,vendor_project=excluded.vendor_project,product=excluded.product,known_ransomware=excluded.known_ransomware,notes=excluded.notes`, v.CVEID, null(v.Name), null(v.DateAdded), null(v.DueDate), null(v.VendorProject), null(v.Product), null(v.KnownRansomware), null(v.Notes))
	if err != nil {
		return Change[KEV]{}, err
	}
	if err = s.touch(ctx, tx, v.CVEID); err != nil {
		return Change[KEV]{}, err
	}
	return Change[KEV]{Changed: true, Old: old, New: &v}, nil
}

func (s Store) InsertEPSS(ctx context.Context, v EPSS, tx ...*sql.Tx) (bool, error) {
	r, e := s.executor(tx).ExecContext(ctx, `INSERT OR IGNORE INTO epss(cve_id,score,percentile,date) VALUES(?,?,?,?)`, v.CVEID, v.Score, v.Percentile, v.Date)
	if e != nil {
		return false, e
	}
	n, e := r.RowsAffected()
	if e == nil && n > 0 {
		e = s.touch(ctx, tx, v.CVEID)
	}
	return n > 0, e
}

// UpsertRepo stores a graded GitHub repository. A repo seen before keeps its
// first_seen but takes the new kind, grade and description, since a repo's
// description can change. It reports whether the row is new.
func (s Store) UpsertRepo(ctx context.Context, v Exploit, tx ...*sql.Tx) (bool, error) {
	x := s.executor(tx)
	var kind, grade, desc, published string
	e := x.QueryRowContext(ctx, `SELECT kind,grade,description,published FROM exploits WHERE cve_id=? AND source=? AND url=? ORDER BY kind LIMIT 1`, v.CVEID, v.Source, v.URL).Scan(&kind, &grade, &desc, &published)
	if errors.Is(e, sql.ErrNoRows) {
		if _, e = x.ExecContext(ctx, `INSERT INTO exploits(cve_id,kind,source,url,first_seen,published,description,grade) VALUES(?,?,?,?,?,?,?,?)`, v.CVEID, v.Kind, v.Source, v.URL, v.FirstSeen, v.Published, v.Description, v.Grade); e != nil {
			return false, e
		}
		return true, s.touch(ctx, tx, v.CVEID)
	}
	if v.Published == "" {
		v.Published = published
	}
	if e != nil || (kind == v.Kind && grade == v.Grade && desc == v.Description && published == v.Published) {
		return false, e
	}
	if _, e = x.ExecContext(ctx, `DELETE FROM exploits WHERE cve_id=? AND source=? AND url=? AND kind<>?`, v.CVEID, v.Source, v.URL, kind); e != nil {
		return false, e
	}
	if _, e = x.ExecContext(ctx, `UPDATE exploits SET kind=?,grade=?,description=?,published=? WHERE cve_id=? AND source=? AND url=?`, v.Kind, v.Grade, v.Description, v.Published, v.CVEID, v.Source, v.URL); e != nil {
		return false, e
	}
	if kind != v.Kind || grade != v.Grade {
		e = s.touch(ctx, tx, v.CVEID)
	}
	return false, e
}

func (s Store) UpsertExploit(ctx context.Context, v Exploit, tx ...*sql.Tx) (bool, error) {
	r, e := s.executor(tx).ExecContext(ctx, `INSERT OR IGNORE INTO exploits(cve_id,kind,source,url,first_seen) VALUES(?,?,?,?,?)`, v.CVEID, v.Kind, v.Source, v.URL, v.FirstSeen)
	if e != nil {
		return false, e
	}
	n, e := r.RowsAffected()
	if e == nil && n > 0 {
		e = s.touch(ctx, tx, v.CVEID)
	}
	return n > 0, e
}
func (s Store) SetRisk(ctx context.Context, v Risk, tx ...*sql.Tx) (bool, error) {
	x := s.executor(tx)
	b, e := jsonText(v.Reasons)
	if e != nil {
		return false, e
	}
	var high int
	var reasons, since string
	e = x.QueryRowContext(ctx, `SELECT is_high_risk,reasons,since FROM risk WHERE cve_id=?`, v.CVEID).Scan(&high, &reasons, &since)
	if e == nil && high == boolInt(v.High) && reasons == b && since == v.Since {
		return false, nil
	}
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return false, e
	}
	_, e = x.ExecContext(ctx, `INSERT INTO risk(cve_id,is_high_risk,reasons,since) VALUES(?,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET is_high_risk=excluded.is_high_risk,reasons=excluded.reasons,since=excluded.since`, v.CVEID, boolInt(v.High), b, v.Since)
	return true, e
}

// SetManualRisk stores or replaces an administrator's manual risk reason.
func (s Store) SetManualRisk(ctx context.Context, cveID, reason string, createdBy *int64, at time.Time) error {
	if !ValidCVEID(cveID) || strings.TrimSpace(reason) == "" {
		return errors.New("invalid manual risk")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO manual_risk(cve_id,reason,created_by,created_at) VALUES(?,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET reason=excluded.reason,created_by=excluded.created_by,created_at=excluded.created_at`, cveID, reason, createdBy, at.UTC().Format(time.RFC3339Nano))
	if err == nil {
		err = s.touch(ctx, []*sql.Tx{tx}, cveID)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// ClearManualRisk removes a manual risk mark; the collector re-evaluates the CVE.
func (s Store) ClearManualRisk(ctx context.Context, cveID string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM manual_risk WHERE cve_id=?`, cveID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	if err = s.touch(ctx, []*sql.Tx{tx}, cveID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s Store) StartRun(ctx context.Context, source string, at time.Time) (int64, error) {
	r, e := s.DB.ExecContext(ctx, `INSERT INTO source_runs(source,started_at,status) VALUES(?,?,?)`, source, at.UTC().Format(time.RFC3339Nano), "running")
	if e != nil {
		return 0, e
	}
	return r.LastInsertId()
}
func (s Store) FinishRun(ctx context.Context, id int64, status, message string, records int, at time.Time) error {
	_, e := s.DB.ExecContext(ctx, `UPDATE source_runs SET finished_at=?,status=?,error=?,records=? WHERE id=?`, at.UTC().Format(time.RFC3339Nano), status, null(message), records, id)
	return e
}

type ListFilter struct {
	// Query is the search box text in the structured syntax of package search.
	Query, Vendor string
	// Product keeps CVEs of this product (any spelling with the same key).
	Product      string
	Since, Until string
	// MinCVSS keeps CVEs with a CVSS base score at or above it (0: any).
	MinCVSS float64
	Badge   string
	All     bool
	// Sort: "" or "date" (newest activity first), "score" (highest score first).
	Sort string
	// Terms are extra structured conditions (browse pages), ANDed with Query.
	Terms search.Query
	// ActiveSince keeps CVEs with activity (published, KEV addition, event) on
	// or after this date (trending).
	ActiveSince string
	// PublishedOn keeps CVEs published on this YYYY-MM-DD day (archive).
	PublishedOn string
	// AttentionSince / AttentionKEVSince keep CVEs with a "needs attention"
	// trigger: new ITW signal, new exploit or EPSS crossing since
	// AttentionSince, or a KEV addition since AttentionKEVSince.
	AttentionSince, AttentionKEVSince string
	// KEVSince keeps CVEs added to CISA KEV on or after this date.
	KEVSince string
	// KEVDueFrom / KEVDueBefore keep CVEs whose CISA KEV due date is in
	// [from, before).
	KEVDueFrom, KEVDueBefore string
	// OnlyIDs keeps just the CVEs in IDs (the "my inventory" filter).
	OnlyIDs bool
	IDs     []string
}
type HighRiskCVE struct {
	CVE
	Reasons         []string          `json:"risk_reasons"`
	RiskSince       string            `json:"high_risk_since,omitempty"`
	EPSSScore       *float64          `json:"epss_score,omitempty"`
	EPSSPercentile  *float64          `json:"epss_percentile,omitempty"`
	Badges          []string          `json:"badges"`
	Score           *int              `json:"score"`
	ScoreComponents []score.Component `json:"score_components"`
	VendorProducts  []VendorProduct   `json:"-"`
	// Trigger dates from the scores table (needs attention).
	KEVAdded, ITWSeen, ExploitSeen, EPSSCrossed string `json:"-"`
}

var cmpOps = map[string]string{"=": "=", ">": ">", ">=": ">=", "<": "<", "<=": "<="}

// searchClauses turns a parsed query into SQL conditions over cves c and
// scores s. Values are always bound parameters; operators are whitelisted.
func searchClauses(q search.Query) ([]string, []any) {
	var where []string
	var args []any
	for _, t := range q.Terms {
		if ValidCVEID(strings.ToUpper(t)) {
			where = append(where, "c.id=?")
			args = append(args, strings.ToUpper(t))
			continue
		}
		where = append(where, `(c.id LIKE ? ESCAPE '\' OR c.title LIKE ? ESCAPE '\' OR c.description LIKE ? ESCAPE '\')`)
		like := "%" + escapeLike(t) + "%"
		args = append(args, like, like, like)
	}
	index := func(kind string, values []string) {
		for _, v := range values {
			where = append(where, "c.id IN (SELECT cve_id FROM cve_index WHERE kind=? AND value=?)")
			args = append(args, kind, v)
		}
	}
	keys := func(kind string, values []string) {
		for _, v := range values {
			where = append(where, "c.id IN (SELECT cve_id FROM cve_index WHERE kind=? AND value=?)")
			args = append(args, kind, search.Key(v))
		}
	}
	keys("vendor_key", q.Vendors)
	keys("product_key", q.Products)
	index("cwe", q.CWEs)
	if len(q.Years) > 0 {
		var ors []string
		for _, y := range q.Years {
			ors = append(ors, "(c.id>=? AND c.id<?)")
			args = append(args, fmt.Sprintf("CVE-%d-", y), fmt.Sprintf("CVE-%d.", y))
		}
		where = append(where, "("+strings.Join(ors, " OR ")+")")
	}
	for _, p := range q.Packages {
		if p.Ecosystem != "" {
			where = append(where, "c.id IN (SELECT cve_id FROM affected WHERE ecosystem=? AND package=?)")
			args = append(args, p.Ecosystem, p.Name)
		} else {
			where = append(where, "c.id IN (SELECT cve_id FROM affected WHERE package=?)")
			args = append(args, p.Name)
		}
	}
	num := func(col string, cmps []search.Cmp) {
		for _, c := range cmps {
			op, ok := cmpOps[c.Op]
			if !ok {
				continue
			}
			where = append(where, col+" "+op+" ?")
			args = append(args, c.Value)
		}
	}
	num("c.cvss_score", q.CVSS)
	num("s.epss", q.EPSS)
	num("s.score", q.Score)
	flags := map[string]string{
		"kev":     "EXISTS(SELECT 1 FROM kev k WHERE k.cve_id=c.id)",
		"itw":     "(EXISTS(SELECT 1 FROM kev k WHERE k.cve_id=c.id) OR EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='itw'))",
		"exploit": "(" + ExploitExistsSQL("c.id") + " OR EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='poc_hint'))",
		"exp":     "EXISTS(SELECT 1 FROM exploits e WHERE e.cve_id=c.id AND lower(e.kind)='exp')",
		"poc":     "(" + PoCExistsSQL("c.id") + " OR EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='poc_hint'))",
		"nuclei":  "EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='nuclei')",
		"patch":   `c."references" LIKE '%Patch%'`,
	}
	for _, name := range search.FlagNames {
		v, ok := q.Flags[name]
		if !ok {
			continue
		}
		if v {
			where = append(where, flags[name])
		} else {
			where = append(where, "NOT "+flags[name])
		}
	}
	return where, args
}

var riskAlias, scoreAlias = regexp.MustCompile(`\br\.`), regexp.MustCompile(`\bs\.`)

func (s Store) ListHighRisk(ctx context.Context, f ListFilter, page, pageSize int) ([]HighRiskCVE, int, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 200 {
		pageSize = 50
	}
	where := []string{"c.rejected=0"}
	if !f.All {
		where = append(where, "r.is_high_risk=1")
	}
	args := []any{}
	q := search.Parse(f.Query)
	q.Merge(f.Terms)
	clauses, clauseArgs := searchClauses(q)
	where = append(where, clauses...)
	args = append(args, clauseArgs...)
	if f.Vendor != "" {
		where = append(where, `(c.vendors LIKE ? ESCAPE '\' OR c.id IN (SELECT cve_id FROM cve_index WHERE kind='vendor_key' AND value=?))`)
		args = append(args, "%\""+escapeLike(f.Vendor)+"\"%", search.Key(f.Vendor))
	}
	if f.Product != "" {
		where = append(where, `(c.products LIKE ? ESCAPE '\' OR c.id IN (SELECT cve_id FROM cve_index WHERE kind='product_key' AND value=?))`)
		args = append(args, "%\""+escapeLike(f.Product)+"\"%", search.Key(f.Product))
	}
	if f.OnlyIDs {
		ids, _ := json.Marshal(f.IDs)
		if f.IDs == nil {
			ids = []byte("[]")
		}
		where = append(where, "c.id IN (SELECT value FROM json_each(?))")
		args = append(args, string(ids))
	}
	if f.MinCVSS > 0 {
		where = append(where, "c.cvss_score>=?")
		args = append(args, f.MinCVSS)
	}
	if f.Since != "" {
		where = append(where, "c.published>=?")
		args = append(args, tz.Start(f.Since))
	}
	if f.Until != "" {
		where = append(where, "c.published<?")
		args = append(args, tz.End(f.Until))
	}
	if f.KEVSince != "" {
		where = append(where, "EXISTS(SELECT 1 FROM kev k WHERE k.cve_id=c.id AND k.date_added>=?)")
		args = append(args, f.KEVSince)
	}
	if f.KEVDueBefore != "" {
		where = append(where, "EXISTS(SELECT 1 FROM kev k WHERE k.cve_id=c.id AND k.due_date>=? AND k.due_date<?)")
		args = append(args, f.KEVDueFrom, f.KEVDueBefore)
	}
	if f.ActiveSince != "" {
		where = append(where, "s.activity>=?")
		args = append(args, tz.Start(f.ActiveSince))
	}
	if f.PublishedOn != "" {
		where = append(where, "c.published>=? AND c.published<?")
		args = append(args, tz.Start(f.PublishedOn), tz.End(f.PublishedOn))
	}
	if f.AttentionSince != "" || f.AttentionKEVSince != "" {
		since, kevSince := f.AttentionSince, f.AttentionKEVSince
		if since == "" {
			since = "9999"
		}
		if kevSince == "" {
			kevSince = "9999"
		}
		if f.OnlyIDs {
			// Already narrowed to a few CVEs: check those.
			where = append(where, "(s.kev_added>=? OR s.itw_seen>=? OR s.exploit_seen>=? OR s.epss_crossed>=?)")
		} else {
			where = append(where, `c.id IN (SELECT cve_id FROM scores WHERE kev_added>=? UNION SELECT cve_id FROM scores WHERE itw_seen>=?
				UNION SELECT cve_id FROM scores WHERE exploit_seen>=? UNION SELECT cve_id FROM scores WHERE epss_crossed>=?)`)
		}
		since = tz.Start(since)
		args = append(args, kevSince, since, since, since)
	}
	switch f.Badge {
	case "kev":
		where = append(where, "EXISTS(SELECT 1 FROM kev k WHERE k.cve_id=c.id)")
	case "exp":
		where = append(where, "EXISTS(SELECT 1 FROM exploits e WHERE e.cve_id=c.id AND lower(e.kind)='exp')")
	case "poc":
		where = append(where, PoCExistsSQL("c.id"))
	case "patch":
		where = append(where, `c."references" LIKE '%Patch%'`)
	case "itw":
		where = append(where, "(EXISTS(SELECT 1 FROM kev k WHERE k.cve_id=c.id) OR EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='itw'))")
	case "nuclei":
		where = append(where, "EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='nuclei')")
	}
	clause := strings.Join(where, " AND ")
	// Join only the tables the conditions and the order use: both joins look up
	// one row per CVE, which is most of the time of an unfiltered list.
	from := func(sql string) string {
		out := "cves c"
		if riskAlias.MatchString(sql) {
			out += " LEFT JOIN risk r ON r.cve_id=c.id"
		}
		if scoreAlias.MatchString(sql) {
			out += " LEFT JOIN scores s ON s.cve_id=c.id"
		}
		return out
	}
	var total int
	if e := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM `+from(clause)+` WHERE `+clause, args...).Scan(&total); e != nil {
		return nil, 0, e
	}
	// Default ("Newest first") is the publish date, the date the lists show.
	// The bare column lets SQLite walk idx_cves_published; NULLs sort last.
	order := `c.published DESC,c.id DESC`
	if f.Sort == "score" {
		order = `COALESCE(s.score,-1) DESC,COALESCE(c.published,'') DESC,c.id DESC`
	}
	// Two steps: pick the page's ids using only the cheap sort columns, then
	// load display columns (badge subqueries, latest EPSS) for those ids only.
	args = append(args, pageSize, (page-1)*pageSize)
	idRows, e := s.DB.QueryContext(ctx, `SELECT c.id FROM `+from(clause+" "+order)+` WHERE `+clause+` ORDER BY `+order+` LIMIT ? OFFSET ?`, args...)
	if e != nil {
		return nil, 0, e
	}
	var ids []any
	pos := map[string]int{}
	for idRows.Next() {
		var id string
		if e = idRows.Scan(&id); e != nil {
			idRows.Close()
			return nil, 0, e
		}
		pos[id] = len(ids)
		ids = append(ids, id)
	}
	if e = idRows.Err(); e != nil {
		idRows.Close()
		return nil, 0, e
	}
	idRows.Close()
	if len(ids) == 0 {
		return []HighRiskCVE{}, total, nil
	}
	rows, e := s.DB.QueryContext(ctx, `SELECT c.id,CASE WHEN c.title=c.id AND COALESCE(k.name,'')<>'' THEN k.name ELSE c.title END,c.description,c.published,c.last_modified,c.cvss_score,c.cvss_vector,c.cvss_version,c.severity,c.cwe,c.vendors,c.products,c.cna_vendors,c.cna_products,c."references",COALESCE(r.reasons,'[]'),COALESCE(r.since,''),eps.score,eps.percentile,COALESCE(k.vendor_project,''),COALESCE(k.product,''),EXISTS(SELECT 1 FROM kev k2 WHERE k2.cve_id=c.id),EXISTS(SELECT 1 FROM exploits x WHERE x.cve_id=c.id AND lower(x.kind)='exp'),`+PoCExistsSQL("c.id")+`,c."references" LIKE '%Patch%',EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='itw'),EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=c.id AND g.kind='nuclei'),s.score,COALESCE(s.components,'[]'),COALESCE(s.kev_added,''),COALESCE(s.itw_seen,''),COALESCE(s.exploit_seen,''),COALESCE(s.epss_crossed,'') FROM cves c LEFT JOIN kev k ON k.cve_id=c.id LEFT JOIN risk r ON r.cve_id=c.id LEFT JOIN scores s ON s.cve_id=c.id LEFT JOIN epss eps ON eps.cve_id=c.id AND eps.date=(SELECT MAX(e.date) FROM epss e WHERE e.cve_id=c.id) WHERE c.id IN (?`+strings.Repeat(",?", len(ids)-1)+`)`, ids...)
	if e != nil {
		return nil, 0, e
	}
	out := []HighRiskCVE{}
	var ranked [][]string // per row: products in display order
	var unowned []string  // shown products of CVEs with several vendors
	for rows.Next() {
		var item HighRiskCVE
		var published, modified, vector, version, severity sql.NullString
		var score sql.NullFloat64
		var cwe, vendors, products, cnaVendors, cnaProducts, refs, reasons string
		var epsScore, epsPercentile sql.NullFloat64
		var kevVendor, kevProduct string
		var kev, exp, poc, patch, itw, nuclei int
		var total sql.NullInt64
		var comps string
		if e = rows.Scan(&item.ID, &item.Title, &item.Description, &published, &modified, &score, &vector, &version, &severity, &cwe, &vendors, &products, &cnaVendors, &cnaProducts, &refs, &reasons, &item.RiskSince, &epsScore, &epsPercentile, &kevVendor, &kevProduct, &kev, &exp, &poc, &patch, &itw, &nuclei, &total, &comps, &item.KEVAdded, &item.ITWSeen, &item.ExploitSeen, &item.EPSSCrossed); e != nil {
			rows.Close()
			return nil, 0, e
		}
		if total.Valid {
			n := int(total.Int64)
			item.Score = &n
		}
		item.ScoreComponents = noComponents()
		if e = decode(comps, &item.ScoreComponents); e != nil {
			rows.Close()
			return nil, 0, e
		}
		item.Published, item.LastModified = published.String, modified.String
		item.CVSSVector, item.CVSSVersion, item.Severity = vector.String, version.String, severity.String
		if score.Valid {
			n := score.Float64
			item.CVSSScore = &n
		}
		if epsScore.Valid {
			n := epsScore.Float64
			item.EPSSScore = &n
		}
		if epsPercentile.Valid {
			n := epsPercentile.Float64
			item.EPSSPercentile = &n
		}
		if kev != 0 {
			item.Badges = append(item.Badges, "KEV")
		}
		if itw != 0 {
			item.Badges = append(item.Badges, "ITW")
		}
		if exp != 0 {
			item.Badges = append(item.Badges, "EXP")
		}
		if poc != 0 {
			item.Badges = append(item.Badges, "PoC")
		}
		if nuclei != 0 {
			item.Badges = append(item.Badges, "Nuclei")
		}
		if patch != 0 {
			item.Badges = append(item.Badges, "Patch")
		}
		if e = decode(cwe, &item.CWE); e != nil {
			return nil, 0, e
		}
		if e = decode(vendors, &item.Vendors); e != nil {
			return nil, 0, e
		}
		if e = decode(products, &item.Products); e != nil {
			return nil, 0, e
		}
		if len(item.Vendors) == 0 && len(item.Products) == 0 {
			// NVD has not mapped it yet: show what the CNA wrote.
			_ = decode(cnaVendors, &item.Vendors)
			_ = decode(cnaProducts, &item.Products)
		}
		if len(item.Vendors) == 0 && len(item.Products) == 0 {
			if kevVendor+kevProduct != "" {
				item.VendorProducts = append(item.VendorProducts, VendorProduct{Vendor: kevVendor, Product: kevProduct})
			}
		}
		byRank := RankProducts(item.Products, item.Title, item.Description)
		ranked = append(ranked, byRank)
		if len(item.Vendors) > 1 {
			for _, p := range byRank[:min(len(byRank), shownProducts)] {
				unowned = append(unowned, search.NormName(p))
			}
		}
		if e = decode(refs, &item.References); e != nil {
			return nil, 0, e
		}
		if e = decode(reasons, &item.Reasons); e != nil {
			return nil, 0, e
		}
		out = append(out, item)
	}
	if e = rows.Err(); e != nil {
		rows.Close()
		return nil, 0, e
	}
	if e = rows.Close(); e != nil {
		return nil, 0, e
	}
	owners, e := s.productOwners(ctx, unowned)
	if e != nil {
		return nil, 0, e
	}
	for i := range out {
		out[i].VendorProducts = append(out[i].VendorProducts, vendorProducts(out[i].Vendors, ranked[i], owners)...)
	}
	sort.SliceStable(out, func(i, j int) bool { return pos[out[i].ID] < pos[out[j].ID] })
	return out, total, nil
}
func (s Store) ListEvents(ctx context.Context, id string) ([]Event, error) {
	rows, e := s.DB.QueryContext(ctx, `SELECT id,cve_id,type,payload,created_at FROM events WHERE cve_id=? ORDER BY created_at,id`, id)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var v Event
		if e = rows.Scan(&v.ID, &v.CVEID, &v.Type, &v.Payload, &v.CreatedAt); e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s Store) GetKEV(ctx context.Context, id string) (*KEV, error) {
	v := new(KEV)
	err := s.DB.QueryRowContext(ctx, `SELECT cve_id,COALESCE(name,''),COALESCE(date_added,''),COALESCE(due_date,''),COALESCE(vendor_project,''),COALESCE(product,''),COALESCE(known_ransomware,''),COALESCE(notes,'') FROM kev WHERE cve_id=?`, id).Scan(&v.CVEID, &v.Name, &v.DateAdded, &v.DueDate, &v.VendorProject, &v.Product, &v.KnownRansomware, &v.Notes)
	if err != nil {
		return nil, err
	}
	return v, nil
}

func (s Store) ListExploits(ctx context.Context, id string) ([]Exploit, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT cve_id,kind,source,url,first_seen,published,description,grade FROM exploits WHERE cve_id=? ORDER BY CASE lower(kind) WHEN 'exp' THEN 0 WHEN 'poc' THEN 1 ELSE 2 END,first_seen,url`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Exploit{}
	for rows.Next() {
		var v Exploit
		if err = rows.Scan(&v.CVEID, &v.Kind, &v.Source, &v.URL, &v.FirstSeen, &v.Published, &v.Description, &v.Grade); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s Store) GetRisk(ctx context.Context, id string) (*Risk, error) {
	v := new(Risk)
	var high int
	var reasons string
	err := s.DB.QueryRowContext(ctx, `SELECT cve_id,is_high_risk,reasons,since FROM risk WHERE cve_id=?`, id).Scan(&v.CVEID, &high, &reasons, &v.Since)
	if err != nil {
		return nil, err
	}
	v.High = high != 0
	if err = json.Unmarshal([]byte(reasons), &v.Reasons); err != nil {
		return nil, err
	}
	return v, nil
}

func jsonText(v any) (string, error) {
	rv := reflect.ValueOf(v)
	if rv.IsValid() && rv.Kind() == reflect.Slice && rv.IsNil() {
		v = reflect.MakeSlice(rv.Type(), 0, 0).Interface()
	}
	b, e := json.Marshal(v)
	return string(b), e
}
func escapeLike(v string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(v)
}
func decode(s string, v any) error { return json.Unmarshal([]byte(s), v) }
func null(s string) any {
	if s == "" {
		return nil
	}
	return s
}
func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
func equal(a, b CVE) bool { x, _ := jsonText(a); y, _ := jsonText(b); return x == y }

func stubTitle(id, title string) string {
	if t := strings.TrimSpace(title); t != "" {
		return t
	}
	return id
}

// VendorProduct is one entry of a CVE row's short software list. Vendor is
// empty when it is not known whose product it is; More counts the products
// left out (Vendor and Product are then empty).
type VendorProduct struct {
	Vendor, Product string
	More            int
}

func (v VendorProduct) String() string {
	if v.More > 0 {
		return "+" + strconv.Itoa(v.More)
	}
	return strings.TrimSpace(v.Vendor + " " + v.Product)
}

// RankProducts orders a CVE's products for display: those named in the title
// first, then those named in the description, so a vCenter CVE that also
// lists Cloud Foundation shows vCenter.
func RankProducts(products []string, title, description string) []string {
	title, description = strings.ToLower(title), strings.ToLower(description)
	rank := func(p string) int {
		for _, w := range strings.FieldsFunc(strings.ToLower(p), func(r rune) bool { return r == '_' || r == ' ' || r == '-' }) {
			if len(w) < 3 {
				continue
			}
			switch {
			case strings.Contains(title, w):
				return 2
			case strings.Contains(description, w):
				return 1
			}
			return 0
		}
		return 0
	}
	ranked := append([]string(nil), products...)
	sort.SliceStable(ranked, func(i, j int) bool { return rank(ranked[i]) > rank(ranked[j]) })
	return ranked
}

// shownProducts is how many products a CVE row names.
const shownProducts = 2

// vendorProducts is the short software list of a CVE row. A CVE stores its
// vendors and products as two separate lists, so with several vendors the
// owner of a product comes from owners (see productOwners); an unknown owner
// is left out rather than guessed.
func vendorProducts(vendors, ranked []string, owners map[string]map[string]int) []VendorProduct {
	var out []VendorProduct
	if len(ranked) == 0 {
		for i, v := range vendors {
			if i == 3 {
				return append(out, VendorProduct{More: len(vendors) - 3})
			}
			out = append(out, VendorProduct{Vendor: v})
		}
		return out
	}
	for i, p := range ranked {
		if i == shownProducts {
			return append(out, VendorProduct{More: len(ranked) - shownProducts})
		}
		vp := VendorProduct{Product: p}
		if len(vendors) == 1 {
			vp.Vendor = vendors[0]
		} else {
			best := 0
			for _, v := range vendors {
				if n := owners[search.NormName(p)][search.NormName(v)]; n > best {
					vp.Vendor, best = v, n
				}
			}
		}
		out = append(out, vp)
	}
	return out
}

// productOwners counts, for each product, the vendors of the CVEs that name
// that product and exactly one vendor: there the owner is certain.
func (s Store) productOwners(ctx context.Context, products []string) (map[string]map[string]int, error) {
	out := map[string]map[string]int{}
	if len(products) == 0 {
		return out, nil
	}
	list, err := jsonText(products)
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT p.value,min(v.value),count(*) FROM cve_index p JOIN cve_index v ON v.cve_id=p.cve_id AND v.kind='vendor'
		WHERE p.kind='product' AND p.value IN (SELECT value FROM json_each(?)) GROUP BY p.value,p.cve_id HAVING count(*)=1`, list)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p, v string
		var n int
		if err = rows.Scan(&p, &v, &n); err != nil {
			return nil, err
		}
		if out[p] == nil {
			out[p] = map[string]int{}
		}
		out[p][v]++
	}
	return out, rows.Err()
}
