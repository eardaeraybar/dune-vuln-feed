package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

type newsView struct {
	Source, Title, URL, Published string
	// Exploited is the vendor's own exploitation statement (PSIRT feeds).
	Exploited string
	Safe      bool
	CVEs      []string
	// MoreCVEs counts the CVE ids not shown in the row.
	MoreCVEs int
}

// newsPageSize is the number of early-warning items per page.
const newsPageSize = 50

// newsCVEs is the number of CVE ids shown per early-warning row.
const newsCVEs = 3

type sourceOption struct {
	Label, URL string
	Count      int
	On         bool
}

// news serves /news: recent advisory-feed and vendor PSIRT items; items that
// name no CVE yet are early warnings (Full Disclosure posts, CERT notes before
// assignment…). ?filter=exploited keeps items whose vendor reports
// exploitation; ?source= keeps one publisher (by display name).
func (s Server) news(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := q.Get("filter")
	onlyNoCVE, onlyExploited := filter == "no-cve", filter == "exploited"
	fail := func() {
		s.message(w, r, http.StatusInternalServerError, "Something Went Wrong", "Please try again later.")
	}

	// Publishers, grouped by display name (CERT-FR has two feeds).
	bySource := map[string][]string{}
	counts := map[string]int{}
	rows, err := s.Store.DB.QueryContext(r.Context(), `SELECT source,count(*) FROM news_items GROUP BY source`)
	if err != nil {
		fail()
		return
	}
	for rows.Next() {
		var src string
		var n int
		if rows.Scan(&src, &n) != nil {
			continue
		}
		l := sourceLabel(src)
		bySource[l] = append(bySource[l], src)
		counts[l] += n
	}
	rows.Close()
	source := q.Get("source")
	if _, ok := bySource[source]; !ok {
		source = ""
	}
	link := func(src, flt string) string {
		v := url.Values{}
		if src != "" {
			v.Set("source", src)
		}
		if flt != "" {
			v.Set("filter", flt)
		}
		if enc := v.Encode(); enc != "" {
			return "/news?" + enc
		}
		return "/news"
	}
	labels := make([]string, 0, len(bySource))
	for l := range bySource {
		labels = append(labels, l)
	}
	sort.Slice(labels, func(i, j int) bool { return strings.ToLower(labels[i]) < strings.ToLower(labels[j]) })
	sources := []sourceOption{{"All sources", link("", filter), 0, source == ""}}
	for _, l := range labels {
		sources = append(sources, sourceOption{l, link(l, filter), counts[l], source == l})
	}

	var where []string
	var args []any
	if onlyNoCVE {
		where = append(where, `cve_ids='[]'`)
	} else if onlyExploited {
		where = append(where, `exploited<>''`)
	}
	if source != "" {
		srcs := bySource[source]
		where = append(where, `source IN (?`+strings.Repeat(",?", len(srcs)-1)+`)`)
		for _, v := range srcs {
			args = append(args, v)
		}
	}
	cond := ""
	if len(where) > 0 {
		cond = ` WHERE ` + strings.Join(where, " AND ")
	}
	var total int
	if err = s.Store.DB.QueryRowContext(r.Context(), `SELECT count(*) FROM news_items`+cond, args...).Scan(&total); err != nil {
		fail()
		return
	}
	page := pageParam(r)
	if pastEnd(w, r, page, total, newsPageSize) {
		return
	}
	rows, err = s.Store.DB.QueryContext(r.Context(), `SELECT source,url,title,published,cve_ids,exploited FROM news_items`+cond+
		` ORDER BY COALESCE(NULLIF(published,''),first_seen) DESC, first_seen DESC LIMIT ? OFFSET ?`, append(args, newsPageSize, (page-1)*newsPageSize)...)
	if err != nil {
		fail()
		return
	}
	var items []newsView
	for rows.Next() {
		var v newsView
		var cves string
		if rows.Scan(&v.Source, &v.URL, &v.Title, &v.Published, &cves, &v.Exploited) != nil {
			continue
		}
		_ = json.Unmarshal([]byte(cves), &v.CVEs)
		if len(v.CVEs) > newsCVEs {
			v.MoreCVEs = len(v.CVEs) - newsCVEs
			v.CVEs = v.CVEs[:newsCVEs]
		}
		v.Source = sourceLabel(v.Source)
		v.Safe = safeURL(v.URL)
		items = append(items, v)
	}
	rows.Close()
	data := map[string]any{"PageTitle": "Early Warnings & Advisories", "Items": items, "OnlyNoCVE": onlyNoCVE, "OnlyExploited": onlyExploited,
		"Sources": sources, "Source": source, "AllURL": link(source, ""), "ExploitedURL": link(source, "exploited"), "NoCVEURL": link(source, "no-cve")}
	pageNav(r, data, page, total, newsPageSize)
	s.render(w, r, http.StatusOK, "news.html", data)
}

// sourceLabel is the display name of an advisory or news feed.
func sourceLabel(src string) string {
	if l := advisorySources[src]; l != "" {
		return l
	}
	return sourceName(src)
}
