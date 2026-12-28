// Package osv imports affected packages and fixed versions from the OSV
// bucket. OSV carries GitHub Security Advisories (GHSA) for language
// ecosystems and distribution data (Debian, Ubuntu, Red Hat, SUSE, Alpine…),
// so it also covers GHSA (S14) and distro fix status (S9).
package osv

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"dune/internal/source"
	"dune/internal/store"
)

const (
	DefaultBase = "https://osv-vulnerabilities.storage.googleapis.com"
	cursorKey   = "osv_modified"
)

var DefaultEcosystems = []string{"npm", "PyPI", "Go", "Maven", "crates.io", "NuGet", "Packagist", "RubyGems", "Pub", "Hex", "GitHub Actions",
	"Debian", "Ubuntu", "Alpine", "Red Hat", "SUSE", "openSUSE", "AlmaLinux", "Rocky Linux"}

type Source struct {
	Store      store.Store
	Client     *source.HTTPClient
	Base       string
	Ecosystems []string
	// Limit caps records fetched per run (default 3000).
	Limit int
	Now   func() time.Time
}

func (s *Source) Name() string { return "osv" }

func (s *Source) Fetch(ctx context.Context, _ time.Time) error {
	return source.Run(ctx, s.Store, s.Name(), s.fetch)
}

type Vuln struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Upstream  []string `json:"upstream"`
	Summary   string   `json:"summary"`
	Published string   `json:"published"`
	Withdrawn string   `json:"withdrawn"`
	Database  struct {
		Severity any `json:"severity"` // a string in GHSA records
	} `json:"database_specific"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

var (
	cveRe       = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	embeddedCVE = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
)

// CVEs lists the CVE ids a record is about.
func (v Vuln) CVEs() []string {
	seen := map[string]bool{}
	var out []string
	for _, id := range append(append([]string{v.ID}, v.Aliases...), v.Upstream...) {
		id = strings.TrimPrefix(strings.TrimPrefix(id, "UBUNTU-"), "DEBIAN-")
		if cveRe.MatchString(id) && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// NewCVEDays bounds which GitHub advisories may bring in a CVE that Dune does
// not track yet: GitHub reviews some CVEs weeks after they were published,
// and names others before CVE.org has a record.
const NewCVEDays = 30

func (v Vuln) isGHSA() bool { return strings.HasPrefix(v.ID, "GHSA-") }

// track adds the CVEs of a recent GitHub advisory that are not known yet,
// with the advisory's title and date until CVE.org or NVD describe them.
func (s *Source) track(ctx context.Context, tx *sql.Tx, v Vuln, known map[string]bool) error {
	if !v.isGHSA() || v.Withdrawn != "" {
		return nil
	}
	at, err := time.Parse(time.RFC3339Nano, v.Published)
	if err != nil || at.Before(source.Now(s.Now).AddDate(0, 0, -NewCVEDays)) {
		return nil
	}
	for _, cve := range v.CVEs() {
		if known[cve] {
			continue
		}
		if err = s.Store.EnsureCVE(ctx, tx, cve, v.Summary); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE cves SET published=? WHERE id=? AND published IS NULL`, at.UTC().Format("2006-01-02T15:04:05.000"), cve); err != nil {
			return err
		}
		known[cve] = true
	}
	return nil
}

// save stores what a record says about one tracked CVE.
func (s *Source) save(ctx context.Context, tx *sql.Tx, v Vuln, rows []store.Affected, cve, now string) error {
	if err := s.Store.ReplaceAffected(ctx, cve, "osv", v.ID, rows, tx); err != nil {
		return err
	}
	if !v.isGHSA() {
		return nil
	}
	status := ""
	if sev, _ := v.Database.Severity.(string); sev != "" {
		status = strings.ToLower(sev) + " severity"
	}
	_, err := s.Store.UpsertAdvisory(ctx, store.Advisory{Source: "ghsa", ID: v.ID, CVEID: cve, URL: "https://github.com/advisories/" + v.ID, Title: v.Summary, Published: v.Published, Status: status}, now, tx)
	return err
}

// Rows flattens ranges into introduced→fixed pairs (SEMVER and ECOSYSTEM).
func (v Vuln) Rows() []store.Affected {
	var out []store.Affected
	for _, a := range v.Affected {
		eco := a.Package.Ecosystem
		if i := strings.Index(eco, ":"); i > 0 {
			eco = eco[:i] // "Debian:12" → "Debian"
		}
		if a.Package.Name == "" {
			continue
		}
		added := false
		for _, r := range a.Ranges {
			if r.Type == "GIT" {
				continue
			}
			var cur *store.Affected
			for _, e := range r.Events {
				if in, ok := e["introduced"]; ok {
					cur = &store.Affected{Ecosystem: eco, Package: a.Package.Name, Introduced: in}
				}
				fx, hasFix := e["fixed"]
				if !hasFix {
					fx, hasFix = e["last_affected"]
					if hasFix {
						fx = "≤" + fx
					}
				}
				if hasFix {
					if cur == nil {
						cur = &store.Affected{Ecosystem: eco, Package: a.Package.Name}
					}
					cur.Fixed = fx
					out = append(out, *cur)
					cur = nil
					added = true
				}
			}
			if cur != nil {
				out = append(out, *cur)
				added = true
			}
		}
		if !added {
			out = append(out, store.Affected{Ecosystem: eco, Package: a.Package.Name})
		}
	}
	return out
}

func (s *Source) fetch(ctx context.Context) (int, error) {
	base := strings.TrimRight(s.Base, "/")
	if base == "" {
		base = DefaultBase
	}
	c := s.Client
	if c == nil {
		c = &source.HTTPClient{MaxBody: 1 << 30}
	}
	ecos := s.Ecosystems
	if len(ecos) == 0 {
		ecos = DefaultEcosystems
	}
	want := map[string]bool{}
	for _, e := range ecos {
		want[e] = true
	}
	limit := s.Limit
	if limit <= 0 {
		limit = 3000
	}
	cursor := source.State(ctx, s.Store.DB, cursorKey)
	if cursor == "" {
		cursor = source.Now(s.Now).Add(-48 * time.Hour).Format(time.RFC3339Nano)
	}
	resp, err := source.Get(ctx, s.Store, c, base+"/modified_id.csv", false, nil)
	if err != nil {
		return 0, err
	}
	// The index is newest first: read until the cursor, then process oldest
	// first so the cursor can advance safely when the limit stops a run.
	type item struct{ ts, eco, id string }
	var items []item
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		ts, path, ok := strings.Cut(sc.Text(), ",")
		if !ok {
			continue
		}
		if ts <= cursor {
			break
		}
		eco, id, ok := strings.Cut(path, "/")
		if !ok || !want[eco] || strings.HasPrefix(id, "MAL-") {
			continue
		}
		items = append(items, item{ts, eco, id})
	}
	resp.Body.Close()
	if err = sc.Err(); err != nil {
		return 0, err
	}
	known, err := source.KnownCVEs(ctx, s.Store.DB)
	if err != nil {
		return 0, err
	}
	// Ids that embed a CVE (UBUNTU-CVE-…, DEBIAN-CVE-…, CVE-…) are skipped
	// without a download when the CVE is not tracked.
	todo := make([]item, 0, len(items))
	for i := len(items) - 1; i >= 0 && len(todo) < limit; i-- {
		if m := embeddedCVE.FindString(items[i].id); m != "" && !known[m] {
			continue
		}
		todo = append(todo, items[i])
	}
	lastTS := ""
	if len(todo) > 0 {
		lastTS = todo[len(todo)-1].ts
	}
	if len(todo) < limit && len(items) > 0 {
		lastTS = items[0].ts // everything up to the newest entry was handled
	}
	// Fetch in parallel, write sequentially (the DB has one connection).
	type result struct {
		v   Vuln
		err error
	}
	results := make([]result, len(todo))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				it := todo[i]
				r, err := source.Get(ctx, s.Store, c, base+"/"+url.PathEscape(it.eco)+"/"+url.PathEscape(it.id)+".json", false, nil)
				if err != nil {
					results[i].err = err
					continue
				}
				results[i].err = json.NewDecoder(r.Body).Decode(&results[i].v)
				r.Body.Close()
			}
		}()
	}
	for i := range todo {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	if err = ctx.Err(); err != nil {
		return 0, err
	}
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := source.TS(source.Now(s.Now))
	count := 0
	for _, res := range results {
		if res.err == nil {
			if err = s.track(ctx, tx, res.v, known); err != nil {
				return 0, err
			}
		}
	}
	for _, res := range results {
		if res.err != nil {
			continue // 404 or bad JSON: skip that record
		}
		v := res.v
		touched := false
		for _, cve := range v.CVEs() {
			if !known[cve] {
				continue
			}
			touched = true
			if err = s.save(ctx, tx, v, v.Rows(), cve, now); err != nil {
				return 0, err
			}
		}
		if touched {
			count++
		}
	}
	if lastTS != "" {
		if err = source.SetState(ctx, tx, cursorKey, lastTS); err != nil {
			return 0, err
		}
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return count, nil
}
