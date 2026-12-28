// Package psirt reads vendor PSIRT feeds for perimeter products (Palo Alto
// Networks, Fortinet, Cisco) straight from the vendor. Vendor advisories often name a
// CVE and say "exploited" hours or days before NVD, KEV or CVE.org do.
//
// Every feed item is kept in news_items (early warnings). For each item the
// source also reads one detail document from the same vendor (PAN: the CVE
// JSON record; Fortinet and Cisco: the CSAF file) to find CVE ids that the feed omits and
// the vendor's exploitation statement. Items are then linked to CVEs as
// advisories; a vendor exploitation statement becomes an "itw" signal, and a
// stub CVE is created for it when no other source knows the CVE yet.
package psirt

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"dune/internal/source"
	"dune/internal/store"
)

// Feed is one vendor feed. Name is the news_items, advisories and signals
// source value.
type Feed struct{ Name, URL string }

var DefaultFeeds = []Feed{
	{"pan", "https://security.paloaltonetworks.com/rss.xml"},
	{"fortinet", "https://filestore.fortinet.com/fortiguard/rss/ir.xml"},
	{"cisco", "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"},
}

// Names lists the vendor source names this package writes.
var Names = []string{"pan", "fortinet", "cisco"}

// namesSQL is Names as an SQL list, for the queries below.
var namesSQL = "'" + strings.Join(Names, "','") + "'"

const (
	panJSON       = "https://security.paloaltonetworks.com/json/"
	ciscoCSAF     = "https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory/"
	fortinetFiles = "https://filestore.fortinet.com/"
	csafNS        = "https://fortiguard.fortinet.com/rss/ns/csaf"
	// recheckEvery is how often a recent item's detail document is read again
	// (vendors update the exploitation statement in place).
	recheckEvery = 6 * time.Hour
	// recentWindow bounds rechecks to items published or first seen recently.
	recentWindow = 30 * 24 * time.Hour
)

type Source struct {
	Store  store.Store
	Client *source.HTTPClient
	Feeds  []Feed
	Now    func() time.Time
	// MaxDetails caps detail-document requests per run (0 = 40).
	MaxDetails int
}

func (s *Source) Name() string { return "psirt" }

func (s *Source) Fetch(ctx context.Context, _ time.Time) error {
	return source.Run(ctx, s.Store, s.Name(), s.fetch)
}

// Item is one parsed vendor feed entry.
type Item struct {
	ID, Title, URL, Published string
	// DetailURL is the vendor's machine-readable document for the item.
	DetailURL string
	CVEs      []string
	// Exploited is the vendor's exploitation statement ("" when none).
	Exploited string
}

type nsText struct {
	XMLName xml.Name
	Text    string `xml:",chardata"`
}

type rssItem struct {
	Title       string   `xml:"title"`
	Links       []nsText `xml:"link"`
	GUID        string   `xml:"guid"`
	PubDate     string   `xml:"pubDate"`
	Description string   `xml:"description"`
}

var (
	cveRe  = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
	idRe   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	tagRe  = regexp.MustCompile(`<[^>]*>`)
	sentRe = regexp.MustCompile(`[.!?]\s+|\n+`)
	// joinRe finds sentences glued together without a space ("bypass.This").
	joinRe = regexp.MustCompile(`([a-z)\]])([.!?])([A-Z])`)
)

// Parse reads a vendor RSS 2.0 feed. Items without an https link or a usable
// id are dropped.
func Parse(feed string, r io.Reader) ([]Item, error) {
	dec := xml.NewDecoder(r)
	dec.Strict = false
	var out []Item
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "item" {
			continue
		}
		var ri rssItem
		if err = dec.DecodeElement(&ri, &se); err != nil {
			return out, err
		}
		if it, ok := itemFrom(feed, ri); ok {
			out = append(out, it)
		}
	}
}

func itemFrom(feed string, ri rssItem) (Item, bool) {
	it := Item{Title: strings.Join(strings.Fields(ri.Title), " ")}
	var csaf string
	for _, l := range ri.Links {
		v := strings.TrimSpace(l.Text)
		switch {
		case l.XMLName.Space == csafNS:
			csaf = v
		case l.XMLName.Space == "" && it.URL == "":
			it.URL = v
		}
	}
	if it.URL == "" {
		it.URL = strings.TrimSpace(ri.GUID)
	}
	u, err := url.Parse(it.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return it, false
	}
	it.ID = u.Path[strings.LastIndex(u.Path, "/")+1:]
	if !idRe.MatchString(it.ID) {
		return it, false
	}
	it.Published = normDate(strings.TrimSpace(ri.PubDate))
	text := PlainText(ri.Description)
	it.CVEs = cves(nil, it.Title+" "+text)
	switch feed {
	case "pan":
		if store.ValidCVEID(it.ID) {
			it.DetailURL = panJSON + it.ID
		}
	case "fortinet":
		if strings.HasPrefix(csaf, fortinetFiles) && !strings.ContainsAny(csaf, " \t\r\n") {
			it.DetailURL = csaf
		}
		it.Exploited = Statement(text)
	case "cisco":
		// The feed link carries tracking parameters; keep the plain page.
		u.RawQuery, u.Fragment = "", ""
		it.URL = u.String()
		if strings.HasPrefix(it.ID, "cisco-sa-") {
			// The exploitation statement is in the CSAF document's
			// "Exploitation and Public Announcements" note, not the feed.
			it.DetailURL = ciscoCSAF + it.ID + "/csaf/" + it.ID + ".json"
		}
	}
	return it, it.Title != ""
}

// PlainText strips markup from an HTML fragment.
func PlainText(s string) string {
	return strings.Join(strings.Fields(html.UnescapeString(tagRe.ReplaceAllString(s, " "))), " ")
}

func cves(have []string, text string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, c := range append(append([]string{}, have...), cveRe.FindAllString(text, -1)...) {
		if !seen[c] && store.ValidCVEID(c) {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

var (
	positive = []string{"malicious exploitation", "attempted exploitation", "malicious use", "exploited in the wild", "exploitation in the wild", "active exploitation", "actively exploited", "attacks that leverage", "number of attacks", "limited exploitation", "exploitation attempts", "observed this to be exploited", "been exploited", "being exploited"}
	negative = []string{"not aware", "unaware", "no evidence", "no known", "not been", "not observed", "not seen", "is not ", "are not ", "has not ", "have not ", "nor "}
)

// Statement returns the first sentence in which the vendor says the issue is
// exploited, or "" when there is none. Negated sentences ("is not aware of
// any malicious exploitation") never count.
func Statement(text string) string {
	for _, sentence := range sentRe.Split(joinRe.ReplaceAllString(text, "$1$2 $3"), -1) {
		l := strings.ToLower(sentence)
		if !containsAny(l, positive) || containsAny(l, negative) {
			continue
		}
		sentence = strings.Join(strings.Fields(sentence), " ")
		// Fortinet appends IoCs run together without separators; the advisory
		// link has them in readable form.
		if i := strings.Index(strings.ToLower(sentence), " with the following indicators"); i > 0 {
			sentence = sentence[:i]
		}
		if r := []rune(sentence); len(r) > 300 {
			sentence = string(r[:300]) + "…"
		}
		return sentence
	}
	return ""
}

func containsAny(s string, subs []string) bool {
	for _, v := range subs {
		if strings.Contains(s, v) {
			return true
		}
	}
	return false
}

func normDate(v string) string {
	for _, l := range []string{time.RFC3339, time.RFC1123Z, time.RFC1123, "Mon, 2 Jan 2006 15:04:05 -0700"} {
		if t, err := time.Parse(l, v); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	return v
}

func (s *Source) feeds() []Feed {
	if len(s.Feeds) > 0 {
		return s.Feeds
	}
	return DefaultFeeds
}

func (s *Source) fetch(ctx context.Context) (int, error) {
	c := s.Client
	if c == nil {
		c = &source.HTTPClient{MaxBody: 16 << 20}
	}
	now := source.Now(s.Now)
	var failures []string
	for _, f := range s.feeds() {
		if err := s.importFeed(ctx, c, f, now); err != nil {
			if err == source.ErrNotModified {
				continue
			}
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			failures = append(failures, f.Name+": "+err.Error())
		}
	}
	failures = append(failures, s.readDetails(ctx, c, now)...)
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	count, err := s.link(ctx, now)
	if err != nil {
		return count, err
	}
	if len(failures) > 0 {
		return count, source.Partial(errorString(strings.Join(failures, "; ")))
	}
	return count, nil
}

func (s *Source) importFeed(ctx context.Context, c *source.HTTPClient, f Feed, now time.Time) error {
	resp, err := source.Get(ctx, s.Store, c, f.URL, true, nil)
	if err != nil {
		return err
	}
	items, perr := Parse(f.Name, resp.Body)
	header := resp.Header
	resp.Body.Close()
	if perr != nil && len(items) == 0 {
		return perr
	}
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ts := source.TS(now)
	for _, it := range items {
		var oldCVEs, oldExploited string
		_ = tx.QueryRowContext(ctx, `SELECT cve_ids,exploited FROM news_items WHERE source=? AND item_id=?`, f.Name, it.ID).Scan(&oldCVEs, &oldExploited)
		var have []string
		_ = json.Unmarshal([]byte(oldCVEs), &have)
		ids, _ := json.Marshal(cves(have, strings.Join(it.CVEs, " ")))
		// Exploitation statements are sticky here: only a fresh read of the
		// detail document (readDetails) may clear one.
		exploited := it.Exploited
		if exploited == "" {
			exploited = oldExploited
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO news_items(source,item_id,url,title,published,cve_ids,first_seen,exploited,detail_url) VALUES(?,?,?,?,?,?,?,?,?)
			ON CONFLICT(source,item_id) DO UPDATE SET url=excluded.url,title=excluded.title,published=excluded.published,cve_ids=excluded.cve_ids,exploited=excluded.exploited,detail_url=excluded.detail_url`,
			f.Name, it.ID, it.URL, it.Title, it.Published, string(ids), ts, exploited, it.DetailURL); err != nil {
			return err
		}
	}
	if err = source.SaveValidators(ctx, tx, f.URL, header); err != nil {
		return err
	}
	return tx.Commit()
}

type pending struct{ source, id, detail, cveIDs string }

// readDetails reads detail documents: once for every item, then again every
// recheckEvery while the item is recent. Fortinet CSAF is only needed while
// the item has no CVE id.
func (s *Source) readDetails(ctx context.Context, c *source.HTTPClient, now time.Time) []string {
	limit := s.MaxDetails
	if limit <= 0 {
		limit = 40
	}
	recent := now.Add(-recentWindow).UTC().Format(time.RFC3339)
	stale := stamp(now.Add(-recheckEvery))
	rows, err := s.Store.DB.QueryContext(ctx, `SELECT n.source,n.item_id,n.detail_url,n.cve_ids FROM news_items n
		LEFT JOIN kv_state k ON k.key='psirt:detail:'||n.source||':'||n.item_id
		WHERE n.source IN (`+namesSQL+`) AND n.detail_url<>'' AND (n.source<>'fortinet' OR n.cve_ids='[]')
		AND (k.value IS NULL OR (k.value<? AND COALESCE(NULLIF(n.published,''),n.first_seen)>=?))
		ORDER BY COALESCE(NULLIF(n.published,''),n.first_seen) DESC LIMIT ?`, stale, recent, limit)
	if err != nil {
		return []string{"details: " + err.Error()}
	}
	var todo []pending
	for rows.Next() {
		var p pending
		if rows.Scan(&p.source, &p.id, &p.detail, &p.cveIDs) == nil {
			todo = append(todo, p)
		}
	}
	rows.Close()
	var failures []string
	for _, p := range todo {
		if ctx.Err() != nil {
			break
		}
		if err := s.readDetail(ctx, c, p, now); err != nil {
			failures = append(failures, p.source+" "+p.id+": "+err.Error())
		}
	}
	return failures
}

func (s *Source) readDetail(ctx context.Context, c *source.HTTPClient, p pending, now time.Time) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.detail, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", source.UserAgent)
	c.SetValidators(p.detail, "", "")
	resp, err := c.Do(ctx, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	found, statement, gone := []string(nil), "", false
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		gone = true // no document: remember the check, do not retry hourly
	case resp.StatusCode != http.StatusOK:
		return errorString("HTTP " + resp.Status)
	default:
		var doc detailDoc
		if err = json.NewDecoder(resp.Body).Decode(&doc); err != nil {
			return err
		}
		found, statement = doc.facts()
	}
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if !gone {
		var have []string
		_ = json.Unmarshal([]byte(p.cveIDs), &have)
		ids, _ := json.Marshal(cves(have, strings.Join(found, " ")))
		q := `UPDATE news_items SET cve_ids=? WHERE source=? AND item_id=?`
		args := []any{string(ids), p.source, p.id}
		if p.source == "pan" || p.source == "cisco" {
			// The PAN record and the Cisco CSAF are the vendor's current
			// statement: they may clear one.
			q = `UPDATE news_items SET cve_ids=?,exploited=? WHERE source=? AND item_id=?`
			args = []any{string(ids), statement, p.source, p.id}
		} else if statement != "" {
			q = `UPDATE news_items SET cve_ids=?,exploited=? WHERE source=? AND item_id=?`
			args = []any{string(ids), statement, p.source, p.id}
		}
		if _, err = tx.ExecContext(ctx, q, args...); err != nil {
			return err
		}
	}
	if err = source.SetState(ctx, tx, "psirt:detail:"+p.source+":"+p.id, stamp(now)); err != nil {
		return err
	}
	return tx.Commit()
}

// detailDoc covers both detail formats: a CVE JSON 5 record (PAN) and a CSAF
// 2.0 document (Fortinet).
type detailDoc struct {
	CVEMetadata struct {
		CVEID string `json:"cveId"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA struct {
			Exploits []struct {
				Value string `json:"value"`
			} `json:"exploits"`
		} `json:"cna"`
	} `json:"containers"`
	Document struct {
		Notes []struct {
			Title string `json:"title"`
			Text  string `json:"text"`
		} `json:"notes"`
	} `json:"document"`
	Vulnerabilities []struct {
		CVE     string `json:"cve"`
		Threats []struct {
			Category string `json:"category"`
			Details  string `json:"details"`
		} `json:"threats"`
	} `json:"vulnerabilities"`
}

func (d detailDoc) facts() ([]string, string) {
	var ids, texts []string
	if d.CVEMetadata.CVEID != "" {
		ids = append(ids, d.CVEMetadata.CVEID)
	}
	for _, e := range d.Containers.CNA.Exploits {
		texts = append(texts, e.Value)
	}
	for _, n := range d.Document.Notes {
		if strings.HasPrefix(strings.ToLower(n.Title), "exploitation") {
			texts = append(texts, n.Text) // Cisco
		}
	}
	for _, v := range d.Vulnerabilities {
		ids = append(ids, v.CVE)
		for _, t := range v.Threats {
			if t.Category == "exploit_status" {
				texts = append(texts, t.Details)
			}
		}
	}
	var valid []string
	for _, id := range ids {
		if store.ValidCVEID(id) {
			valid = append(valid, id)
		}
	}
	return valid, Statement(PlainText(strings.Join(texts, "\n")))
}

type itemRow struct {
	source, id, url, title, published, exploited string
	cves                                         []string
}

// link turns stored items into advisories and itw signals. It re-reads every
// vendor item each run, so a CVE that another source creates later is still
// linked; the store upserts are idempotent.
func (s *Source) link(ctx context.Context, now time.Time) (int, error) {
	rows, err := s.Store.DB.QueryContext(ctx, `SELECT source,item_id,url,title,published,exploited,cve_ids FROM news_items WHERE source IN (`+namesSQL+`) AND cve_ids<>'[]' ORDER BY source,item_id`)
	if err != nil {
		return 0, err
	}
	var items []itemRow
	for rows.Next() {
		var r itemRow
		var ids string
		if err = rows.Scan(&r.source, &r.id, &r.url, &r.title, &r.published, &r.exploited, &ids); err != nil {
			rows.Close()
			return 0, err
		}
		_ = json.Unmarshal([]byte(ids), &r.cves)
		items = append(items, r)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return 0, err
	}
	known, err := source.KnownCVEs(ctx, s.Store.DB)
	if err != nil {
		return 0, err
	}
	type key struct{ source, cve string }
	itw := map[key]itemRow{}
	vendorCVEs := map[key]bool{}
	for _, r := range items {
		for _, c := range r.cves {
			k := key{r.source, c}
			vendorCVEs[k] = true
			if _, ok := itw[k]; !ok && r.exploited != "" {
				itw[k] = r
			}
		}
	}
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	ts := source.TS(now)
	count := 0
	// A vendor saying "exploited" is reason enough to track the CVE now.
	for k, r := range itw {
		if !known[k.cve] {
			if err = s.Store.EnsureCVE(ctx, tx, k.cve, r.title); err != nil {
				return count, err
			}
			known[k.cve] = true
		}
	}
	for _, r := range items {
		for _, c := range r.cves {
			if !known[c] {
				continue
			}
			changed, err := s.Store.UpsertAdvisory(ctx, store.Advisory{Source: r.source, ID: r.id, CVEID: c, URL: r.url, Title: r.title, Published: r.published}, ts, tx)
			if err != nil {
				return count, err
			}
			if changed {
				count++
			}
		}
	}
	keys := make([]key, 0, len(vendorCVEs))
	for k := range vendorCVEs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].source+keys[i].cve < keys[j].source+keys[j].cve })
	for _, k := range keys {
		if !known[k.cve] {
			continue
		}
		if r, ok := itw[k]; ok {
			changed, err := s.Store.UpsertSignal(ctx, store.Signal{CVEID: k.cve, Source: k.source, Kind: "itw", Value: r.exploited, URL: r.url}, ts, tx)
			if err != nil {
				return count, err
			}
			if changed {
				count++
			}
		} else if err = s.Store.DeleteSignal(ctx, k.cve, k.source, "itw", tx); err != nil {
			return count, err
		}
	}
	return count, tx.Commit()
}

// stamp formats check times with a fixed width so they compare as text.
func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

type errorString string

func (e errorString) Error() string { return string(e) }
