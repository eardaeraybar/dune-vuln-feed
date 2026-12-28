// Package advisoryfeeds reads publisher RSS 1.0/2.0 and Atom feeds (JVN,
// CERT/CC, CERT-FR, MS-ISAC, Full Disclosure). Items naming a CVE become advisories;
// every item is also kept in news_items (early warnings for pre-CVE issues).
package advisoryfeeds

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"regexp"
	"strings"
	"time"

	"dune/internal/source"
	"dune/internal/store"
)

type Feed struct{ Name, URL string }

var DefaultFeeds = []Feed{
	{"jvn", "https://jvndb.jvn.jp/en/rss/jvndb_new.rdf"},
	{"certcc", "https://www.kb.cert.org/vulfeed/"},
	{"ms-isac", "https://www.cisecurity.org/feed/advisories"},
	{"fulldisclosure", "https://seclists.org/rss/fulldisclosure.rss"},
	// CERT-FR: "alerte" = active exploitation warnings; "avis" = advisories.
	{"cert-fr", "https://www.cert.cyber.gouv.fr/alerte/feed/"},
	{"cert-fr-avis", "https://www.cert.cyber.gouv.fr/avis/feed/"},
}

type Source struct {
	Store  store.Store
	Client *source.HTTPClient
	Feeds  []Feed
	Now    func() time.Time
}

func (s *Source) Name() string { return "advisoryfeeds" }

func (s *Source) Fetch(ctx context.Context, _ time.Time) error {
	return source.Run(ctx, s.Store, s.Name(), s.fetch)
}

// Item is one parsed feed entry.
type Item struct {
	ID, Title, URL, Published string
	CVEs                      []string
}

type rawItem struct {
	Title string `xml:"title"`
	Links []struct {
		Href string `xml:"href,attr"`
		Text string `xml:",chardata"`
	} `xml:"link"`
	GUID      string `xml:"guid"`
	ID        string `xml:"id"`
	About     string `xml:"about,attr"`
	PubDate   string `xml:"pubDate"`
	DCDate    string `xml:"date"`
	Updated   string `xml:"updated"`
	Published string `xml:"published"`
	Inner     string `xml:",innerxml"`
}

var cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// Parse reads RSS 2.0 (<item>), RSS 1.0/RDF (<item>) and Atom (<entry>).
func Parse(r io.Reader) ([]Item, error) {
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
		if !ok || (se.Name.Local != "item" && se.Name.Local != "entry") {
			continue
		}
		var ri rawItem
		if err = dec.DecodeElement(&ri, &se); err != nil {
			return out, err
		}
		it := Item{Title: strings.Join(strings.Fields(ri.Title), " ")}
		for _, l := range ri.Links {
			if u := strings.TrimSpace(l.Href + l.Text); strings.HasPrefix(u, "http") {
				it.URL = u
				break
			}
		}
		for _, v := range []string{ri.GUID, ri.ID, ri.About, it.URL} {
			if v = strings.TrimSpace(v); v != "" {
				it.ID = v
				break
			}
		}
		for _, v := range []string{ri.Published, ri.PubDate, ri.DCDate, ri.Updated} {
			if v = strings.TrimSpace(v); v != "" {
				it.Published = normDate(v)
				break
			}
		}
		seen := map[string]bool{}
		for _, c := range cveRe.FindAllString(ri.Title+" "+ri.Inner, -1) {
			if !seen[c] {
				seen[c] = true
				it.CVEs = append(it.CVEs, c)
			}
		}
		if it.ID != "" && strings.HasPrefix(it.URL, "http") {
			out = append(out, it)
		}
	}
}

func normDate(v string) string {
	for _, l := range []string{time.RFC1123Z, time.RFC1123, time.RFC3339, "2006-01-02T15:04:05-07:00", "Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST"} {
		if t, err := time.Parse(l, v); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	return v
}

func (s *Source) fetch(ctx context.Context) (int, error) {
	c := s.Client
	if c == nil {
		c = &source.HTTPClient{MaxBody: 32 << 20}
	}
	feeds := s.Feeds
	if len(feeds) == 0 {
		feeds = DefaultFeeds
	}
	known, err := source.KnownCVEs(ctx, s.Store.DB)
	if err != nil {
		return 0, err
	}
	now := source.TS(source.Now(s.Now))
	count := 0
	var failures []string
	for _, f := range feeds {
		resp, err := source.Get(ctx, s.Store, c, f.URL, true, nil)
		if err == source.ErrNotModified {
			continue
		}
		if err != nil {
			failures = append(failures, f.Name+": "+err.Error())
			continue
		}
		items, perr := Parse(resp.Body)
		header := resp.Header
		resp.Body.Close()
		if perr != nil && len(items) == 0 {
			failures = append(failures, f.Name+": "+perr.Error())
			continue
		}
		tx, err := s.Store.DB.BeginTx(ctx, nil)
		if err != nil {
			return count, err
		}
		for _, it := range items {
			cves, _ := json.Marshal(it.CVEs)
			if it.CVEs == nil {
				cves = []byte("[]")
			}
			if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO news_items(source,item_id,url,title,published,cve_ids,first_seen) VALUES(?,?,?,?,?,?,?)`, f.Name, it.ID, it.URL, it.Title, it.Published, string(cves), now); err != nil {
				tx.Rollback()
				return count, err
			}
			for _, cve := range it.CVEs {
				if !known[cve] {
					continue
				}
				changed, err := s.Store.UpsertAdvisory(ctx, store.Advisory{Source: f.Name, ID: it.ID, CVEID: cve, URL: it.URL, Title: it.Title, Published: it.Published}, now, tx)
				if err != nil {
					tx.Rollback()
					return count, err
				}
				if changed {
					count++
				}
			}
		}
		if err = source.SaveValidators(ctx, tx, f.URL, header); err != nil {
			tx.Rollback()
			return count, err
		}
		if err = tx.Commit(); err != nil {
			return count, err
		}
	}
	if len(failures) > 0 {
		return count, source.Partial(errorString(strings.Join(failures, "; ")))
	}
	return count, nil
}

type errorString string

func (e errorString) Error() string { return string(e) }
