package source

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"dune/internal/store"
)

// UserAgent identifies Dune to upstream sources.
const UserAgent = "dune/1.0 (+https://github.com/eardaeraybar/dune-vuln-feed; vulnerability feed aggregator)"

// ErrNotModified means the conditional GET returned 304.
var ErrNotModified = errors.New("not modified")

// Get performs a GET with the ETag/Last-Modified stored for url (when cache is
// true). Callers must close the body, and call SaveValidators inside the
// transaction that commits the parsed data, so a failed import is retried.
func Get(ctx context.Context, st store.Store, c *HTTPClient, url string, cache bool, header http.Header) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	for k, v := range header {
		req.Header[k] = v
	}
	if cache {
		var etag, modified string
		_ = st.DB.QueryRowContext(ctx, `SELECT COALESCE(etag,''),COALESCE(last_modified,'') FROM http_cache WHERE url=?`, url).Scan(&etag, &modified)
		c.SetValidators(url, etag, modified)
	} else {
		c.SetValidators(url, "", "")
	}
	resp, err := c.Do(ctx, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotModified {
		resp.Body.Close()
		return nil, ErrNotModified
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, &StatusError{URL: url, Code: resp.StatusCode, Status: resp.Status}
	}
	return resp, nil
}

// StatusError is a response other than 200 or 304.
type StatusError struct {
	URL    string
	Code   int
	Status string
}

func (e *StatusError) Error() string { return fmt.Sprintf("GET %s: HTTP %s", e.URL, e.Status) }

// IsNotFound reports whether err is an HTTP 404 response.
func IsNotFound(err error) bool {
	var s *StatusError
	return errors.As(err, &s) && s.Code == http.StatusNotFound
}

// SaveValidators stores the response validators for the next conditional GET.
func SaveValidators(ctx context.Context, tx *sql.Tx, url string, h http.Header) error {
	etag, modified := h.Get("ETag"), h.Get("Last-Modified")
	_, err := tx.ExecContext(ctx, `INSERT INTO http_cache(url,etag,last_modified) VALUES(?,NULLIF(?,''),NULLIF(?,'')) ON CONFLICT(url) DO UPDATE SET etag=excluded.etag,last_modified=excluded.last_modified`, url, etag, modified)
	return err
}

// State reads a cursor from kv_state ("" when unset).
func State(ctx context.Context, db *sql.DB, key string) string {
	var v string
	_ = db.QueryRowContext(ctx, `SELECT value FROM kv_state WHERE key=?`, key).Scan(&v)
	return v
}

// SetState writes a cursor in the import transaction.
func SetState(ctx context.Context, tx *sql.Tx, key, value string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO kv_state(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// Now returns f() or the current UTC time.
func Now(f func() time.Time) time.Time {
	if f != nil {
		return f().UTC()
	}
	return time.Now().UTC()
}

// TS formats a timestamp the way the database stores them.
func TS(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func scanKey(name string) string { return "scanned_run_" + name }

// LastScan returns the id of the run in which source name last read its whole
// file (MarkScanned), or, before any such mark exists, its last successful
// run. Runs of the current ctx are never counted.
func LastScan(ctx context.Context, db *sql.DB, name string) (int64, error) {
	cur := store.RunID(ctx)
	if v := State(ctx, db, scanKey(name)); v != "" {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil && (cur == 0 || id < cur) {
			return id, nil
		}
	}
	var id int64
	err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(id),0) FROM source_runs WHERE source=? AND status='success' AND (?=0 OR id<?)`, name, cur, cur).Scan(&id)
	return id, err
}

// MarkScanned records, in the import transaction, that the current run read
// the source's whole file against every known CVE.
func MarkScanned(ctx context.Context, tx *sql.Tx, name string) error {
	id := store.RunID(ctx)
	if id == 0 {
		return nil
	}
	return SetState(ctx, tx, scanKey(name), strconv.FormatInt(id, 10))
}

// KnownCVERuns maps every known CVE id to the run that created its row
// (cves.first_run; 0 for rows older than that column). A CVE whose first_run
// is not below the source's LastScan was never matched against its file, so
// what the source finds for it now is a backfill, not a new publication.
func KnownCVERuns(ctx context.Context, db *sql.DB) (map[string]int64, error) {
	rows, err := db.QueryContext(ctx, `SELECT id,first_run FROM cves`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var id string
		var run int64
		if err = rows.Scan(&id, &run); err != nil {
			return nil, err
		}
		out[id] = run
	}
	return out, rows.Err()
}

// KnownCVEs returns the ids already in the database. Exploit sources attach
// only to known CVEs (NVD/KEV/EPSS decide what is tracked) and re-read their
// whole file each run, so CVEs that arrive later still get matched.
func KnownCVEs(ctx context.Context, db *sql.DB) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT id FROM cves`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
