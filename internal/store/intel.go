package store

import (
	"context"
	"database/sql"
	"strings"
)

// Signal is a per-source fact about a CVE. Kinds: itw (exploited in the
// wild), ssvc (JSON), poc_hint (SSVC exploitation=poc), nuclei, euvd_id.
type Signal struct {
	CVEID     string `json:"-"`
	Source    string `json:"source"`
	Kind      string `json:"kind"`
	Value     string `json:"value,omitempty"`
	URL       string `json:"url,omitempty"`
	FirstSeen string `json:"first_seen"`
}

// UpsertSignal inserts or updates a signal and touches the CVE when it is new
// or its value changed. The CVE row must exist.
func (s Store) UpsertSignal(ctx context.Context, v Signal, now string, tx ...*sql.Tx) (bool, error) {
	r, err := s.executor(tx).ExecContext(ctx, `INSERT INTO signals(cve_id,source,kind,value,url,first_seen,updated_at) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(cve_id,source,kind) DO UPDATE SET value=excluded.value,url=excluded.url,updated_at=excluded.updated_at
		WHERE signals.value<>excluded.value OR signals.url<>excluded.url`, v.CVEID, v.Source, v.Kind, v.Value, v.URL, now, now)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	if n > 0 {
		err = s.touch(ctx, tx, v.CVEID)
	}
	return n > 0, err
}

// DeleteSignal removes a signal (e.g. SSVC downgraded from active).
func (s Store) DeleteSignal(ctx context.Context, cveID, source, kind string, tx ...*sql.Tx) error {
	r, err := s.executor(tx).ExecContext(ctx, `DELETE FROM signals WHERE cve_id=? AND source=? AND kind=?`, cveID, source, kind)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n > 0 {
		return s.touch(ctx, tx, cveID)
	}
	return nil
}

type Advisory struct {
	Source    string `json:"source"`
	ID        string `json:"id"`
	CVEID     string `json:"-"`
	URL       string `json:"url,omitempty"`
	Title     string `json:"title,omitempty"`
	Published string `json:"published,omitempty"`
	Status    string `json:"status,omitempty"`
}

func (s Store) UpsertAdvisory(ctx context.Context, v Advisory, now string, tx ...*sql.Tx) (bool, error) {
	r, err := s.executor(tx).ExecContext(ctx, `INSERT INTO advisories(source,advisory_id,cve_id,url,title,published,status,first_seen) VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(source,advisory_id,cve_id) DO UPDATE SET url=excluded.url,title=excluded.title,published=excluded.published,status=excluded.status
		WHERE advisories.url<>excluded.url OR advisories.title<>excluded.title OR advisories.status<>excluded.status OR advisories.published<>excluded.published`,
		v.Source, v.ID, v.CVEID, v.URL, v.Title, v.Published, v.Status, now)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	if n > 0 {
		err = s.touch(ctx, tx, v.CVEID)
	}
	return n > 0, err
}

type Affected struct {
	CVEID      string `json:"-"`
	Source     string `json:"source"`
	Ecosystem  string `json:"ecosystem"`
	Package    string `json:"package"`
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
	RecordID   string `json:"record_id,omitempty"`
}

// ReplaceAffected replaces every row one record contributed for a CVE.
func (s Store) ReplaceAffected(ctx context.Context, cveID, source, recordID string, rows []Affected, tx ...*sql.Tx) error {
	x := s.executor(tx)
	if _, err := x.ExecContext(ctx, `DELETE FROM affected WHERE cve_id=? AND source=? AND record_id=?`, cveID, source, recordID); err != nil {
		return err
	}
	for _, a := range rows {
		if _, err := x.ExecContext(ctx, `INSERT OR IGNORE INTO affected(cve_id,source,ecosystem,package,introduced,fixed,record_id) VALUES(?,?,?,?,?,?,?)`, cveID, source, a.Ecosystem, a.Package, a.Introduced, a.Fixed, recordID); err != nil {
			return err
		}
	}
	return s.touch(ctx, tx, cveID)
}

func (s Store) ListSignals(ctx context.Context, id string) ([]Signal, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT cve_id,source,kind,value,url,first_seen FROM signals WHERE cve_id=? ORDER BY kind,source`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Signal{}
	for rows.Next() {
		var v Signal
		if err = rows.Scan(&v.CVEID, &v.Source, &v.Kind, &v.Value, &v.URL, &v.FirstSeen); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s Store) ListAdvisories(ctx context.Context, id string) ([]Advisory, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT source,advisory_id,cve_id,url,title,published,status FROM advisories WHERE cve_id=? ORDER BY published DESC,source,advisory_id LIMIT 200`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Advisory{}
	for rows.Next() {
		var v Advisory
		if err = rows.Scan(&v.Source, &v.ID, &v.CVEID, &v.URL, &v.Title, &v.Published, &v.Status); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s Store) ListAffected(ctx context.Context, id string) ([]Affected, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT cve_id,source,ecosystem,package,introduced,fixed,record_id FROM affected WHERE cve_id=? ORDER BY ecosystem,package,introduced LIMIT 500`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Affected{}
	for rows.Next() {
		var v Affected
		if err = rows.Scan(&v.CVEID, &v.Source, &v.Ecosystem, &v.Package, &v.Introduced, &v.Fixed, &v.RecordID); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// FillFromCNA writes CVE.org data into a CVE that NVD has not described yet.
// It creates the row when missing (still flagged for NVD) and never overwrites
// NVD fields; needs_nvd is left untouched so NVD enrichment still happens.
// SetCNAAffected records the vendors and products of a CVE.org record and
// when it was read. It never touches NVD's lists; the index is refreshed
// only when the CNA lists change.
func (s Store) SetCNAAffected(ctx context.Context, id string, vendors, products []string, checked string, tx ...*sql.Tx) error {
	x := s.executor(tx)
	v, _ := jsonText(vendors)
	p, _ := jsonText(products)
	r, err := x.ExecContext(ctx, `UPDATE cves SET cna_vendors=?,cna_products=? WHERE id=? AND (cna_vendors<>? OR cna_products<>?)`, v, p, id, v, p)
	if err != nil {
		return err
	}
	if _, err = x.ExecContext(ctx, `UPDATE cves SET cna_checked=? WHERE id=?`, checked, id); err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n > 0 {
		return s.touch(ctx, tx, id)
	}
	return nil
}

func (s Store) FillFromCNA(ctx context.Context, v CVE, tx ...*sql.Tx) (bool, error) {
	if !ValidCVEID(v.ID) {
		return false, nil
	}
	x := s.executor(tx)
	vendors, _ := jsonText(v.Vendors)
	products, _ := jsonText(v.Products)
	refs, _ := jsonText(v.References)
	cwe, _ := jsonText(v.CWE)
	if _, err := x.ExecContext(ctx, `INSERT INTO cves(id,title,needs_nvd) VALUES(?,?,1) ON CONFLICT(id) DO NOTHING`, v.ID, stubTitle(v.ID, "")); err != nil {
		return false, err
	}
	r, err := x.ExecContext(ctx, `UPDATE cves SET title=?,description=?,published=COALESCE(NULLIF(?,''),published),last_modified=COALESCE(last_modified,NULLIF(?,'')),
		vendors=CASE WHEN vendors='[]' THEN ? ELSE vendors END,products=CASE WHEN products='[]' THEN ? ELSE products END,
		"references"=CASE WHEN "references"='[]' THEN ? ELSE "references" END,cwe=CASE WHEN cwe='[]' THEN ? ELSE cwe END,
		cvss_score=COALESCE(cvss_score,?),cvss_vector=COALESCE(cvss_vector,NULLIF(?,'')),cvss_version=COALESCE(cvss_version,NULLIF(?,'')),severity=COALESCE(severity,NULLIF(?,''))
		WHERE id=? AND description='' AND (title<>? OR ?<>'')`,
		v.Title, v.Description, v.Published, v.LastModified, vendors, products, refs, cwe, v.CVSSScore, v.CVSSVector, v.CVSSVersion, strings.ToUpper(v.Severity), v.ID, v.Title, v.Description)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	if n > 0 {
		err = s.touch(ctx, tx, v.ID)
	}
	return n > 0, err
}
