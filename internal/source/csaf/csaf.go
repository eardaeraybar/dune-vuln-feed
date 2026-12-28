// Package csaf is a generic CSAF 2.0 reader. A provider is either a
// directory with changes.csv ("path","date", newest first) or a ROLIE feed.
// Each document becomes advisories rows (one per CVE) with a VEX/product
// status summary. Ubuntu publishes OpenVEX instead of CSAF; openvex.go reads it.
package csaf

import (
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"dune/internal/source"
	"dune/internal/store"
)

type Provider struct {
	Name string // advisories.source, e.g. "redhat-vex"
	// Directory is the distribution directory URL (ending in "/"); or
	Directory string
	// ROLIE is a ROLIE feed URL.
	ROLIE string
	// Archive is a tar.xz with every OpenVEX document of the provider.
	Archive string
	// PerCVE marks VEX layouts with one document per CVE named after it,
	// so unknown CVEs are skipped without downloading.
	PerCVE bool
	// Page is the human advisory page, with %s for the tracking id (the CVE
	// id for an Archive), for providers whose documents carry no HTML "self"
	// reference.
	Page string
	// Backfill is how far back the first run reads (default 30 days). Runs
	// read oldest first, so a long first window delays the newest documents.
	Backfill time.Duration
}

// indexURL is the URL whose validators tell whether anything changed.
func (p Provider) indexURL() string {
	switch {
	case p.Archive != "":
		return p.Archive
	case p.ROLIE != "":
		return p.ROLIE
	}
	return p.Directory + "changes.csv"
}

var DefaultProviders = []Provider{
	{Name: "redhat-vex", Directory: "https://security.access.redhat.com/data/csaf/v2/vex/", PerCVE: true},
	{Name: "redhat", Directory: "https://security.access.redhat.com/data/csaf/v2/advisories/"},
	{Name: "suse-vex", Directory: "https://ftp.suse.com/pub/projects/security/csaf-vex/", PerCVE: true},
	{Name: "siemens", ROLIE: "https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json"},
	{Name: "cisa-ics", Directory: "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/"},
	// National CERTs: early, curated advisories (TLP:WHITE only).
	{Name: "ncsc-nl", Directory: "https://advisories.ncsc.nl/csaf/v2/", Page: "https://advisories.ncsc.nl/advisory?id=%s"},
	{Name: "bsi", ROLIE: "https://wid.cert-bund.de/.well-known/csaf/white/bsi-wid-white.json", Backfill: 7 * 24 * time.Hour},
	// Microsoft: one advisory per CVE with "Exploited:Yes" in exploit_status.
	// Not PerCVE: a Patch Tuesday 0-day may be unknown here when its document
	// is listed, and an exploited CVE is tracked even then. The retired CVRF
	// reader already filled the last three months, so a short first window
	// keeps the newest documents from waiting behind a backlog.
	{Name: "msrc", Directory: "https://msrc.microsoft.com/csaf/advisories/", Backfill: 7 * 24 * time.Hour},
	// Ubuntu: OpenVEX only. Its Git repository rewrites thousands of files a
	// day, so the archive (~90 MB, rebuilt daily) is the cheaper way to read
	// it. Last, because reading it takes the longest.
	{Name: "ubuntu-vex", Archive: "https://security-metadata.canonical.com/vex/vex-all.tar.xz", Page: "https://ubuntu.com/security/%s"},
}

type Source struct {
	Store     store.Store
	Client    *source.HTTPClient
	Providers []Provider
	// Limit caps documents per provider per run (default 400).
	Limit int
	// Workers is how many documents download at once (default 8).
	Workers int
	Now     func() time.Time
}

func (s *Source) Name() string { return "csaf" }

func (s *Source) Fetch(ctx context.Context, _ time.Time) error {
	return source.Run(ctx, s.Store, s.Name(), s.fetch)
}

type entry struct{ url, date string }

// Doc is the subset of a CSAF 2.0 document Dune reads.
type Doc struct {
	Document struct {
		Title    string `json:"title"`
		Tracking struct {
			ID                 string `json:"id"`
			InitialReleaseDate string `json:"initial_release_date"`
			CurrentReleaseDate string `json:"current_release_date"`
		} `json:"tracking"`
		References []struct {
			Category string `json:"category"`
			URL      string `json:"url"`
		} `json:"references"`
	} `json:"document"`
	Vulnerabilities []struct {
		CVE           string              `json:"cve"`
		Title         string              `json:"title"`
		ProductStatus map[string][]string `json:"product_status"`
		Remediations  []Remediation       `json:"remediations"`
		Threats       []struct {
			Category string `json:"category"`
			Details  string `json:"details"`
		} `json:"threats"`
	} `json:"vulnerabilities"`
}

// exploitedRe matches the vendor exploitation flag in a CSAF exploit_status
// threat, e.g. Microsoft's "Publicly Disclosed:No;Exploited:Yes;...".
var exploitedRe = regexp.MustCompile(`(?i)(^|;)\s*exploited\s*:\s*yes\s*(;|$)`)

// Exploited reports whether a vulnerability's threats say it is exploited,
// returning the exploit_status text.
func Exploited(threats []struct {
	Category string `json:"category"`
	Details  string `json:"details"`
}) string {
	for _, t := range threats {
		if t.Category == "exploit_status" && exploitedRe.MatchString(t.Details) {
			return strings.Join(strings.Fields(t.Details), " ")
		}
	}
	return ""
}

// Status summarises product_status, most actionable first.
func Status(ps map[string][]string) string {
	n := make(map[string]int, len(ps))
	for k, v := range ps {
		n[k] = len(v)
	}
	return statusCounts(n)
}

func statusCounts(ps map[string]int) string {
	var parts []string
	for _, k := range []struct{ key, label string }{
		{"known_affected", "affected"}, {"first_affected", "affected"}, {"last_affected", "affected"},
		{"under_investigation", "investigating"}, {"fixed", "fixed"}, {"first_fixed", "fixed"},
		{"recommended", "fixed"}, {"known_not_affected", "not affected"},
	} {
		if n := ps[k.key]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", k.label, n))
		}
	}
	return strings.Join(parts, " · ")
}

// Remediation is the part of a CSAF remediation the fix status needs.
type Remediation struct {
	Category string `json:"category"`
}

// Fix summarises a vulnerability's remediations: "vendor fix" when the
// vendor ships a fix for any product, "no fix" when it says there is none
// (none_available, no_fix_planned), "" when the document does not say.
// Workarounds and mitigations are not fixes.
func Fix(rs []Remediation) string {
	none := false
	for _, r := range rs {
		switch strings.ToLower(r.Category) {
		case "vendor_fix", "optional_patch":
			return "vendor fix"
		case "none_available", "no_fix_planned":
			none = true
		}
	}
	if none {
		return "no fix"
	}
	return ""
}

// AdvisoryStatus joins the product status summary and the fix summary.
func AdvisoryStatus(ps map[string][]string, rs []Remediation) string {
	parts := []string{}
	for _, p := range []string{Status(ps), Fix(rs)} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, " · ")
}

var (
	cveFile = regexp.MustCompile(`(?i)cve-\d{4}-\d{4,}`)
	idChars = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

func (s *Source) fetch(ctx context.Context) (int, error) {
	c := s.Client
	if c == nil {
		c = &source.HTTPClient{MaxBody: 256 << 20}
	}
	providers := s.Providers
	if len(providers) == 0 {
		providers = DefaultProviders
	}
	known, err := source.KnownCVEs(ctx, s.Store.DB)
	if err != nil {
		return 0, err
	}
	total := 0
	var failures []string
	for _, p := range providers {
		read := s.provider
		if p.Archive != "" {
			read = s.archive
		}
		n, err := read(ctx, c, p, known)
		total += n
		if err != nil {
			failures = append(failures, p.Name+": "+err.Error())
		}
	}
	if len(failures) > 0 {
		return total, source.Partial(errors.New(strings.Join(failures, "; ")))
	}
	return total, nil
}

// index lists the entries newer than cursor. The index is fetched with a
// conditional GET (BSI's ROLIE feed is ~50 MB); ErrNotModified means nothing
// changed. The returned URL and header are the validators to save once every
// listed entry has been read.
func (s *Source) index(ctx context.Context, c *source.HTTPClient, p Provider, cursor string) ([]entry, string, http.Header, error) {
	var out []entry
	u := p.indexURL()
	resp, err := source.Get(ctx, s.Store, c, u, true, nil)
	if err != nil {
		return nil, u, nil, err
	}
	defer resp.Body.Close()
	if p.ROLIE != "" {
		var feed struct {
			Feed struct {
				Entry []struct {
					Updated string `json:"updated"`
					Link    []struct {
						Rel  string `json:"rel"`
						Href string `json:"href"`
					} `json:"link"`
				} `json:"entry"`
			} `json:"feed"`
		}
		if err = json.NewDecoder(resp.Body).Decode(&feed); err != nil {
			return nil, u, nil, err
		}
		for _, e := range feed.Feed.Entry {
			for _, l := range e.Link {
				if l.Rel == "self" && e.Updated > cursor {
					out = append(out, entry{l.Href, e.Updated})
				}
			}
		}
	} else {
		r := csv.NewReader(resp.Body)
		r.FieldsPerRecord = -1
		for {
			rec, err := r.Read()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, u, nil, err
			}
			if len(rec) < 2 {
				continue
			}
			if rec[1] <= cursor {
				break // newest first
			}
			out = append(out, entry{p.Directory + strings.TrimPrefix(rec[0], "/"), rec[1]})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].date < out[j].date })
	return out, u, resp.Header, nil
}

func (s *Source) provider(ctx context.Context, c *source.HTTPClient, p Provider, known map[string]bool) (int, error) {
	key := "csaf_cursor_" + p.Name
	cursor := source.State(ctx, s.Store.DB, key)
	if cursor == "" {
		back := p.Backfill
		if back <= 0 {
			back = 30 * 24 * time.Hour
		}
		cursor = source.Now(s.Now).Add(-back).Format(time.RFC3339)
	}
	entries, indexURL, header, err := s.index(ctx, c, p, cursor)
	if err == source.ErrNotModified {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	limit := s.Limit
	if limit <= 0 {
		limit = 400
	}
	now := source.TS(source.Now(s.Now))
	count := 0
	skipped := "" // cursor of skipped entries, written with the next commit
	defer func() {
		if skipped != "" {
			_ = s.advance(context.WithoutCancel(ctx), key, skipped)
		}
	}()
	// plan lists the entries to download, oldest first; PerCVE entries for
	// unknown CVEs are skipped without a download.
	var plan []int
	complete := true
	for i, e := range entries {
		if p.PerCVE {
			if id := strings.ToUpper(cveFile.FindString(e.url)); id == "" || !known[id] {
				continue
			}
		}
		if len(plan) >= limit {
			complete = false
			break
		}
		plan = append(plan, i)
	}
	// Documents download in parallel (Workers at a time) but are applied in
	// order, so the cursor only moves past documents that are stored. On an
	// early return, in-flight downloads are cancelled and waited for.
	var wg sync.WaitGroup
	defer wg.Wait()
	fctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		d   Doc
		err error
	}
	workers := s.Workers
	if workers <= 0 {
		workers = 8
	}
	futures := make(chan chan result, workers)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(futures)
		for _, i := range plan {
			ch := make(chan result, 1)
			select {
			case futures <- ch:
			case <-fctx.Done():
				return
			}
			wg.Add(1)
			go func(u string) {
				defer wg.Done()
				var r result
				r.d, r.err = s.document(fctx, c, u)
				ch <- r
			}(entries[i].url)
		}
	}()
	pi := 0
	for idx, e := range entries {
		if pi == len(plan) {
			if !complete {
				break
			}
			skipped = e.date
			continue
		}
		if idx != plan[pi] {
			skipped = e.date
			continue
		}
		pi++
		r := <-(<-futures)
		if r.err != nil {
			return count, r.err
		}
		d := r.d
		link := e.url
		if p.Page != "" && idChars.MatchString(d.Document.Tracking.ID) {
			link = fmt.Sprintf(p.Page, url.QueryEscape(d.Document.Tracking.ID))
		}
		for _, r := range d.Document.References {
			if r.Category == "self" && strings.HasPrefix(r.URL, "https://") && !strings.HasSuffix(r.URL, ".json") {
				link = r.URL
				break
			}
		}
		tx, err := s.Store.DB.BeginTx(ctx, nil)
		if err != nil {
			return count, err
		}
		for _, v := range d.Vulnerabilities {
			title := d.Document.Title
			if title == "" {
				title = v.Title
			}
			exploited := Exploited(v.Threats)
			if !known[v.CVE] {
				// A vendor saying "exploited" is reason enough to track the CVE now.
				if exploited == "" || !store.ValidCVEID(v.CVE) {
					continue
				}
				if err = s.Store.EnsureCVE(ctx, tx, v.CVE, title); err != nil {
					tx.Rollback()
					return count, err
				}
				known[v.CVE] = true
			}
			changed, err := s.Store.UpsertAdvisory(ctx, store.Advisory{Source: p.Name, ID: d.Document.Tracking.ID, CVEID: v.CVE, URL: link, Title: title, Published: d.Document.Tracking.InitialReleaseDate, Status: AdvisoryStatus(v.ProductStatus, v.Remediations)}, now, tx)
			if err != nil {
				tx.Rollback()
				return count, err
			}
			if changed {
				count++
			}
			if exploited != "" {
				if changed, err = s.Store.UpsertSignal(ctx, store.Signal{CVEID: v.CVE, Source: p.Name, Kind: "itw", Value: exploited, URL: link}, now, tx); err != nil {
					tx.Rollback()
					return count, err
				}
				if changed {
					count++
				}
			}
		}
		if err = source.SetState(ctx, tx, key, e.date); err != nil {
			tx.Rollback()
			return count, err
		}
		if err = tx.Commit(); err != nil {
			return count, err
		}
		skipped = ""
	}
	if complete {
		// Every listed entry is read: an unchanged index can be skipped.
		if err = s.saveValidators(ctx, indexURL, header); err != nil {
			return count, err
		}
	}
	return count, nil
}

// document downloads and decodes one CSAF document.
func (s *Source) document(ctx context.Context, c *source.HTTPClient, u string) (Doc, error) {
	var d Doc
	resp, err := source.Get(ctx, s.Store, c, u, false, nil)
	if err != nil {
		return d, err
	}
	defer resp.Body.Close()
	if err = json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return d, fmt.Errorf("%s: %w", u, err)
	}
	return d, nil
}

func (s *Source) saveValidators(ctx context.Context, u string, header http.Header) error {
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = source.SaveValidators(ctx, tx, u, header); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Source) advance(ctx context.Context, key, value string) error {
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = source.SetState(ctx, tx, key, value); err != nil {
		return err
	}
	return tx.Commit()
}

// Rewind moves each provider's cursor back to where its first run started
// (the provider's earliest stored advisory minus its backfill window) and
// drops the index validators, so the next runs read every document again.
// It is used after the reader learns a new field (e.g. remediations in
// 2026-12): advisories already stored get it only when re-read. Providers
// with no stored advisories, or whose cursor is already earlier, are left
// alone. It returns the providers that were rewound.
func Rewind(ctx context.Context, db *sql.DB, providers []Provider, only []string) ([]string, error) {
	if len(providers) == 0 {
		providers = DefaultProviders
	}
	want := map[string]bool{}
	for _, n := range only {
		want[strings.TrimSpace(n)] = true
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var done []string
	for _, p := range providers {
		if len(want) > 0 && !want[p.Name] {
			continue
		}
		if p.Archive != "" {
			// No cursor: without validators the whole archive is read again.
			if _, err = tx.ExecContext(ctx, `DELETE FROM http_cache WHERE url=?`, p.indexURL()); err != nil {
				return nil, err
			}
			done = append(done, p.Name)
			continue
		}
		var first string
		if err = tx.QueryRowContext(ctx, `SELECT COALESCE(MIN(first_seen),'') FROM advisories WHERE source=?`, p.Name).Scan(&first); err != nil {
			return nil, err
		}
		t, err := time.Parse(time.RFC3339Nano, first)
		if err != nil {
			continue // nothing stored
		}
		back := p.Backfill
		if back <= 0 {
			back = 30 * 24 * time.Hour
		}
		cursor := t.Add(-back - 24*time.Hour).UTC().Format(time.RFC3339)
		key := "csaf_cursor_" + p.Name
		var cur string
		_ = tx.QueryRowContext(ctx, `SELECT value FROM kv_state WHERE key=?`, key).Scan(&cur)
		if cur != "" && cur <= cursor {
			continue
		}
		if err = source.SetState(ctx, tx, key, cursor); err != nil {
			return nil, err
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM http_cache WHERE url=?`, p.indexURL()); err != nil {
			return nil, err
		}
		done = append(done, p.Name)
	}
	return done, tx.Commit()
}
