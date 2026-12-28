// Package nvd fetches and maps NVD CVE API 2.0 results.
package nvd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"dune/internal/source"
	"dune/internal/store"
)

const DefaultURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

type Source struct {
	Store             store.Store
	Client            *source.HTTPClient
	BaseURL, APIKey   string
	PageSize          int
	RequestsPerWindow int
	WindowDuration    time.Duration
	Now               func() time.Time
	Wait              func(context.Context, time.Duration) error
	LookupLimit       int
	mu                sync.Mutex
	nextRequest       time.Time
}

func (s *Source) Name() string { return "nvd" }

func (s *Source) Fetch(ctx context.Context, since time.Time) error {
	return source.Run(ctx, s.Store, s.Name(), func(runCtx context.Context) (int, error) { return s.fetch(runCtx, since) })
}

func (s *Source) fetch(ctx context.Context, since time.Time) (count int, err error) {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	end := now().UTC()
	if since.IsZero() {
		since = end.Add(-120 * 24 * time.Hour)
	}
	windows, err := SplitWindows(since.UTC(), end)
	if err != nil {
		return 0, err
	}
	for _, w := range windows {
		if err = s.fetchWindow(ctx, w.Start, w.End, &count); err != nil {
			return count, err
		}
	}
	if err = s.fetchPending(ctx, &count); err != nil {
		return count, err
	}
	return count, nil
}

// RecheckAfter is how long a pending CVE that NVD did not have waits before
// it is looked up again.
const RecheckAfter = 6 * time.Hour

func (s *Source) fetchPending(ctx context.Context, count *int) error {
	limit := s.LookupLimit
	if limit <= 0 {
		limit = 500
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	checkedAt := now().UTC()
	// Never-asked CVEs first, then the ones asked longest ago; a CVE NVD did
	// not have is asked again only after RecheckAfter.
	rows, err := s.Store.DB.QueryContext(ctx, `SELECT id FROM cves
		WHERE needs_nvd=1 AND (nvd_checked_at IS NULL OR nvd_checked_at < ?)
		ORDER BY nvd_checked_at IS NOT NULL, nvd_checked_at, rowid LIMIT ?`,
		checkedAt.Add(-RecheckAfter).Format(time.RFC3339Nano), limit)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	failed := 0
	for _, id := range ids {
		if err = s.waitRate(ctx); err != nil {
			return err
		}
		base := s.BaseURL
		if base == "" {
			base = DefaultURL
		}
		u, e := url.Parse(base)
		if e != nil {
			return e
		}
		q := u.Query()
		q.Set("cveId", id)
		u.RawQuery = q.Encode()
		resp, e := s.do(ctx, u.String())
		if e != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			failed++
			continue
		}
		var page response
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			failed++
			continue
		}
		e = json.NewDecoder(resp.Body).Decode(&page)
		resp.Body.Close()
		if e != nil {
			return e
		}
		if len(page.Vulnerabilities) == 0 {
			if _, e = s.Store.DB.ExecContext(ctx, `UPDATE cves SET nvd_checked_at=? WHERE id=?`, checkedAt.Format(time.RFC3339Nano), id); e != nil {
				return e
			}
			continue
		}
		seen := make(map[string]struct{}, len(page.Vulnerabilities))
		for _, item := range page.Vulnerabilities {
			if _, exists := seen[item.CVE.ID]; exists {
				continue
			}
			seen[item.CVE.ID] = struct{}{}
			v, ok := Map(item.CVE)
			if !ok {
				continue
			}
			tx, e := s.Store.DB.BeginTx(ctx, nil)
			if e != nil {
				return e
			}
			_, e = s.Store.UpsertCVE(ctx, v, tx)
			if e == nil {
				_, e = tx.ExecContext(ctx, "UPDATE cves SET needs_nvd=0 WHERE id=?", v.ID)
			}
			if e == nil {
				e = tx.Commit()
			} else {
				_ = tx.Rollback()
			}
			if e != nil {
				return e
			}
			*count++
		}
	}
	if failed > 0 {
		return source.Partial(fmt.Errorf("%d of %d NVD pending lookups failed; needs_nvd remains set", failed, len(ids)))
	}
	return nil
}

// do sends an NVD request. NVD signals rate limiting with 403, 429 or 503; those
// are retried with exponential backoff (30 s doubling, capped at 5 min, 6
// attempts in total, Retry-After honoured). Other statuses are returned as is.
func (s *Source) do(ctx context.Context, rawURL string) (*http.Response, error) {
	client := s.client()
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, err
		}
		if s.APIKey != "" {
			req.Header.Set("apiKey", s.APIKey)
		}
		resp, err := client.Do(ctx, req)
		if err != nil {
			return nil, err
		}
		switch resp.StatusCode {
		case http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable:
		default:
			return resp, nil
		}
		resp.Body.Close()
		if attempt >= 5 {
			return nil, fmt.Errorf("NVD HTTP status %s after %d attempts", resp.Status, attempt+1)
		}
		delay := 30 * time.Second << attempt
		if d, ok := source.RetryAfter(resp.Header, time.Now()); ok && d > delay {
			delay = d
		}
		if delay > 5*time.Minute {
			delay = 5 * time.Minute
		}
		if err := s.waitBackoff(ctx, delay); err != nil {
			return nil, err
		}
	}
}

func (s *Source) client() *source.HTTPClient {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Client == nil {
		s.Client = &source.HTTPClient{Retries: -1}
	}
	return s.Client
}

type Window struct{ Start, End time.Time }

// SplitWindows returns non-overlapping inclusive intervals no longer than 120 days.
func SplitWindows(start, end time.Time) ([]Window, error) {
	start, end = start.UTC(), end.UTC()
	if end.Before(start) {
		return nil, fmt.Errorf("NVD end precedes start")
	}
	const max = 120 * 24 * time.Hour
	var out []Window
	for cursor := start; ; {
		last := cursor.Add(max)
		if last.After(end) {
			last = end
		}
		out = append(out, Window{cursor, last})
		if last.Equal(end) {
			break
		}
		cursor = last.Add(time.Nanosecond)
	}
	return out, nil
}

func (s *Source) fetchWindow(ctx context.Context, start, end time.Time, count *int) error {
	base := s.BaseURL
	if base == "" {
		base = DefaultURL
	}
	pageSize := s.PageSize
	if pageSize <= 0 || pageSize > 2000 {
		pageSize = 2000
	}
	for index := 0; ; {
		if err := s.waitRate(ctx); err != nil {
			return err
		}
		u, err := url.Parse(base)
		if err != nil {
			return err
		}
		q := u.Query()
		q.Set("lastModStartDate", start.Format("2006-01-02T15:04:05.000Z"))
		q.Set("lastModEndDate", end.Format("2006-01-02T15:04:05.000Z"))
		q.Set("startIndex", fmt.Sprint(index))
		q.Set("resultsPerPage", fmt.Sprint(pageSize))
		u.RawQuery = q.Encode()
		resp, err := s.do(ctx, u.String())
		if err != nil {
			return err
		}
		var page response
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return fmt.Errorf("NVD HTTP status %s", resp.Status)
		}
		err = json.NewDecoder(resp.Body).Decode(&page)
		resp.Body.Close()
		if err != nil {
			return err
		}
		tx, e := s.Store.DB.BeginTx(ctx, nil)
		if e != nil {
			return e
		}
		seen := make(map[string]struct{}, len(page.Vulnerabilities))
		for _, item := range page.Vulnerabilities {
			if _, exists := seen[item.CVE.ID]; exists {
				continue
			}
			seen[item.CVE.ID] = struct{}{}
			if strings.EqualFold(item.CVE.VulnStatus, "Rejected") {
				_, e = tx.ExecContext(ctx, "UPDATE cves SET rejected=1 WHERE id=?", item.CVE.ID)
				if e != nil {
					tx.Rollback()
					return e
				}
				continue
			}
			cve, ok := Map(item.CVE)
			if !ok {
				continue
			}
			_, e = s.Store.UpsertCVE(ctx, cve, tx)
			if e != nil {
				_ = tx.Rollback()
				return e
			}
			*count++
		}
		if e = tx.Commit(); e != nil {
			return e
		}
		index += len(page.Vulnerabilities)
		if len(page.Vulnerabilities) == 0 || index >= page.TotalResults {
			break
		}
	}
	return nil
}

func (s *Source) waitRate(ctx context.Context) error {
	limit := s.RequestsPerWindow
	if limit <= 0 {
		limit = 5
		if s.APIKey != "" {
			limit = 50
		}
	}
	duration := s.WindowDuration
	if duration <= 0 {
		duration = 30 * time.Second
	}
	wait := s.Wait
	if wait == nil {
		wait = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	s.mu.Lock()
	clock := time.Now
	if s.Now != nil {
		clock = s.Now
	}
	now := clock()
	delay := time.Duration(0)
	if !s.nextRequest.IsZero() && now.Before(s.nextRequest) {
		delay = s.nextRequest.Sub(now)
	}
	s.nextRequest = now.Add(duration / time.Duration(limit))
	s.mu.Unlock()
	if delay > 0 {
		return wait(ctx, delay)
	}
	return nil
}

func (s *Source) waitBackoff(ctx context.Context, d time.Duration) error {
	if s.Wait != nil {
		return s.Wait(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Mapping structs follow NVD's nested API 2.0 representation.
type response struct {
	TotalResults    int             `json:"totalResults"`
	Vulnerabilities []vulnerability `json:"vulnerabilities"`
}
type vulnerability struct {
	CVE cve `json:"cve"`
}
type cve struct {
	ID             string          `json:"id"`
	VulnStatus     string          `json:"vulnStatus"`
	Published      string          `json:"published"`
	LastModified   string          `json:"lastModified"`
	Descriptions   []langText      `json:"descriptions"`
	Weaknesses     []weakness      `json:"weaknesses"`
	Metrics        metrics         `json:"metrics"`
	Configurations []configuration `json:"configurations"`
	References     []reference     `json:"references"`
}
type langText struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}
type weakness struct {
	Description []langText `json:"description"`
}
type metrics struct {
	V4  []metric `json:"cvssMetricV40"`
	V31 []metric `json:"cvssMetricV31"`
	V30 []metric `json:"cvssMetricV30"`
}
type metric struct {
	Type         string `json:"type"`
	CVSS         cvss   `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"`
}
type cvss struct {
	Version      string  `json:"version"`
	Vector       string  `json:"vectorString"`
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
}
type configuration struct {
	Nodes []node `json:"nodes"`
}
type node struct {
	CPE []cpeMatch `json:"cpeMatch"`
}
type cpeMatch struct {
	Criteria   string `json:"criteria"`
	Vulnerable bool   `json:"vulnerable"`
}
type reference struct {
	URL  string   `json:"url"`
	Tags []string `json:"tags"`
}

// cpeParts splits a CPE 2.3 name at its unescaped colons and removes the
// backslash escapes ("dna_spaces\\:_connector" is one part).
func cpeParts(s string) []string {
	parts := []string{""}
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			parts[len(parts)-1] += string(s[i])
		case s[i] == ':':
			parts = append(parts, "")
		default:
			parts[len(parts)-1] += string(s[i])
		}
	}
	return parts
}

func Map(v cve) (store.CVE, bool) {
	if !store.ValidCVEID(v.ID) {
		return store.CVE{}, false
	}
	out := store.CVE{ID: v.ID, Published: v.Published, LastModified: v.LastModified}
	for _, d := range v.Descriptions {
		if d.Lang == "en" {
			out.Description = d.Value
			break
		}
	}
	out.Title = MakeTitle(out.Description)
	for _, w := range v.Weaknesses {
		for _, d := range w.Description {
			if strings.HasPrefix(d.Value, "CWE-") {
				out.CWE = append(out.CWE, d.Value)
			}
		}
	}
	var chosen *metric
	version := ""
	for _, candidate := range []struct {
		list    []metric
		version string
	}{{v.Metrics.V4, "4.0"}, {v.Metrics.V31, "3.1"}, {v.Metrics.V30, "3.0"}} {
		if len(candidate.list) > 0 {
			chosen = &candidate.list[0]
			for i := range candidate.list {
				if strings.EqualFold(candidate.list[i].Type, "Primary") {
					chosen = &candidate.list[i]
					break
				}
			}
			version = candidate.version
			break
		}
	}
	if chosen != nil {
		score := chosen.CVSS.BaseScore
		out.CVSSScore = &score
		out.CVSSVersion = version
		out.CVSSVector = chosen.CVSS.Vector
		out.Severity = chosen.CVSS.BaseSeverity
		if out.Severity == "" {
			out.Severity = chosen.BaseSeverity
		}
	}
	for _, conf := range v.Configurations {
		for _, n := range conf.Nodes {
			for _, item := range n.CPE {
				if !item.Vulnerable {
					continue
				}
				parts := cpeParts(item.Criteria)
				if len(parts) > 5 {
					out.Vendors = append(out.Vendors, parts[3])
					out.Products = append(out.Products, parts[4])
				}
			}
		}
	}
	out.Vendors = unique(out.Vendors)
	out.Products = unique(out.Products)
	out.CWE = unique(out.CWE)
	for _, r := range v.References {
		out.References = append(out.References, store.Reference{URL: r.URL, Tags: append([]string(nil), r.Tags...)})
	}
	return out, true
}
func unique(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, x := range in {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

const linuxKernelPrefix = "In the Linux kernel, the following vulnerability has been resolved:"

// MakeTitle derives a one-line title from a CVE description. Linux kernel
// CVEs use a fixed preamble, so their title is the commit subject that follows.
func MakeTitle(description string) string {
	description = strings.TrimSpace(strings.ReplaceAll(description, "\u00a0", " "))
	if rest, ok := strings.CutPrefix(description, linuxKernelPrefix); ok {
		rest = strings.TrimSpace(rest)
		if line, _, _ := strings.Cut(rest, "\n"); strings.TrimSpace(line) != "" {
			return clipTitle("Linux kernel: " + strings.TrimSpace(line))
		}
	}
	first, rest := firstSentence(dropPreamble(description))
	// CNAs (GitHub advisories especially) often open with product
	// boilerplate: "Next.js is a React framework for …". Use the next
	// sentence, which describes the vulnerability.
	if productIntro.MatchString(first) {
		if next, _ := firstSentence(dropPreamble(rest)); len(next) > 20 {
			return clipTitle(next)
		}
	}
	return clipTitle(first)
}

// Retitle returns the title a stored CVE should have under the current rule.
// A title that is not text from the description was written by the CNA and is
// kept.
func Retitle(title, description string) string {
	flat := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	made := MakeTitle(description)
	if made == "" || !strings.Contains(flat(description), flat(strings.TrimSuffix(strings.TrimPrefix(title, "Linux kernel: "), "…"))) {
		return title
	}
	return made
}

var productIntro = regexp.MustCompile(`^[^ ]+(?: [A-Z0-9][^ ]*){0,4} (?:is|are) (?:a|an|the) `)

// preambles are openings that say nothing about the vulnerability.
var preambles = []*regexp.Regexp{
	// A section heading: "### Summary", "Description:", "Impact" on its own line.
	regexp.MustCompile(`^#{1,6}[ \t][^\n]*\n`),
	regexp.MustCompile(`(?i)^(?:description|summary|impact|overview|details)\s*(?::|\n)`),
	// CVE program notes; they stay in the description.
	regexp.MustCompile(`(?i)^(?:\*\*|")\s*(?:unsupported[ -]when[ -]assigned|product not supported when assigned|disputed)\s*(?:\*\*|")`),
	regexp.MustCompile(`^\[This CNA information record[^\]]*\]`),
	regexp.MustCompile(`(?i)^<(?:p|br|div|span)\b[^>]*>`),
	// Stray punctuation: ". The Arm …", ": Improper …", "-A weakness …".
	regexp.MustCompile(`^(?:[.:;,\x{2013}-]\s+|-)`),
}

// dropPreamble removes preambles from the start of s, unless nothing is left.
func dropPreamble(s string) string {
	for again := true; again; {
		again = false
		for _, re := range preambles {
			if loc := re.FindStringIndex(s); loc != nil {
				if rest := strings.TrimSpace(s[loc[1]:]); rest != "" {
					s, again = rest, true
				}
			}
		}
	}
	return s
}

// shortTitle is the length below which a line or sentence is a fragment
// ("A", "In", "Joomla!") that the text after it completes.
const shortTitle = 25

// firstSentence returns the first sentence of s on one line, and what follows
// it. A sentence ends at a . or ? followed by whitespace or the end of text,
// so "before 1.2.3" and "e.g." stay intact, or at a line break that does not
// just wrap the text.
func firstSentence(s string) (first, rest string) {
	end := len(s)
scan:
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\n':
			if !wraps(s[:i], s[i+1:]) {
				end = i
				break scan
			}
		case '.', '?':
			if i+1 < len(s) && !strings.ContainsRune(" \t\r\n", rune(s[i+1])) {
				continue
			}
			word := s[strings.LastIndexAny(s[:i], " (\n")+1 : i]
			if s[i] == '.' && abbreviations[strings.ToLower(word)] {
				continue
			}
			end = i + 1
			break scan
		}
	}
	return strings.Join(strings.Fields(s[:end]), " "), strings.TrimSpace(s[end:])
}

// wraps reports whether the text continues over the line break between
// before and after: before is a fragment or ends mid-phrase, or after starts
// in lower case.
func wraps(before, after string) bool {
	before, after = strings.TrimSpace(before), strings.TrimSpace(after)
	if after == "" {
		return false
	}
	if r, _ := utf8.DecodeRuneInString(after); unicode.IsLower(r) || len(before) < shortTitle || strings.HasSuffix(before, ",") {
		return true
	}
	return openWords[strings.ToLower(before[strings.LastIndexAny(before, " \n")+1:])]
}

// openWords cannot end a sentence, so a line that ends in one continues.
var openWords = map[string]bool{"a": true, "an": true, "the": true, "of": true, "in": true, "on": true, "to": true, "by": true, "for": true, "with": true, "and": true, "or": true, "from": true, "via": true, "using": true, "is": true, "are": true}

var abbreviations = map[string]bool{"e.g": true, "i.e": true, "etc": true, "vs": true, "inc": true, "ltd": true, "corp": true, "co": true, "no": true, "ver": true, "v": true, "auth": true, "unauth": true}

func clipTitle(s string) string {
	if len([]rune(s)) <= 140 {
		return s
	}
	r := []rune(s)[:139]
	if i := strings.LastIndex(string(r), " "); i > 60 {
		r = []rune(string(r)[:i])
	}
	return strings.TrimSpace(string(r)) + "…"
}
