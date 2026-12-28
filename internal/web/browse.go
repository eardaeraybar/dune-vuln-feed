package web

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"dune/internal/inventory"
	"dune/internal/notify"
	"dune/internal/search"
	"dune/internal/store"
	"dune/internal/tz"
)

const browsePageSize = 50

// now is the current time in the display zone, so its date is the day users see.
func (s Server) now() time.Time {
	if s.Now != nil {
		return s.Now().In(tz.Zone)
	}
	return time.Now().In(tz.Zone)
}

// vendorPath returns the browse URL of a vendor, or "" when the name cannot be linked.
func vendorPath(name string) string {
	n := search.NormName(name)
	if !search.ValidName(n) {
		return ""
	}
	return "/vendor/" + url.PathEscape(n)
}

func productPath(vendor, product string) string {
	v, p := search.NormName(vendor), search.NormName(product)
	if !search.ValidName(v) || !search.ValidName(p) {
		return ""
	}
	return "/vendor/" + url.PathEscape(v) + "/" + url.PathEscape(p)
}

func packagePath(ecosystem, name string) string {
	if !validEcosystem(ecosystem) || !search.ValidPackage(name) {
		return ""
	}
	segs := strings.Split(name, "/")
	for i := range segs {
		segs[i] = url.PathEscape(segs[i])
	}
	return "/package/" + url.PathEscape(ecosystem) + "/" + strings.Join(segs, "/")
}

func validEcosystem(e string) bool {
	if _, ok := search.Ecosystems[strings.ToLower(e)]; ok {
		return true
	}
	return search.ValidName(e)
}

// pageNav fills Page/Pages/Prev/Next for a paginated page.
func pageNav(r *http.Request, data map[string]any, page, total, size int) {
	pages := max((total+size-1)/size, 1)
	data["Page"], data["Pages"], data["Total"] = page, pages, total
	q := r.URL.Query()
	link := func(p int) string {
		q.Set("page", strconv.Itoa(p))
		return r.URL.Path + "?" + q.Encode()
	}
	if page > 1 {
		data["Prev"] = link(page - 1)
	}
	if page < pages {
		data["Next"] = link(page + 1)
	}
}

func pageParam(r *http.Request) int {
	p, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if p < 1 || p > 10000 {
		return 1
	}
	return p
}

// browseSort maps the sort parameter of browse pages (default: score).
func browseSort(r *http.Request) (string, string) {
	if r.URL.Query().Get("sort") == "date" {
		return "published", "date"
	}
	return "score", "score"
}

func (s Server) notFound(w http.ResponseWriter, r *http.Request) {
	s.message(w, r, http.StatusNotFound, "Page Not Found", "The page you asked for does not exist.")
}

func (s Server) dbError(w http.ResponseWriter, r *http.Request, what string, err error) {
	log.Printf("%s: %v", what, err)
	s.message(w, r, http.StatusInternalServerError, "Something Went Wrong", "Please try again later.")
}

// browse renders a paginated CVE list for a vendor, product or package page.
func (s Server) browse(w http.ResponseWriter, r *http.Request, data map[string]any, terms search.Query) {
	page := pageParam(r)
	sortKey, sortName := browseSort(r)
	items, total, err := s.Store.ListHighRisk(r.Context(), store.ListFilter{All: true, Sort: sortKey, Terms: terms}, page, browsePageSize)
	if err != nil {
		s.dbError(w, r, "browse", err)
		return
	}
	if pastEnd(w, r, page, total, browsePageSize) {
		return
	}
	if total == 0 {
		if m, ok := data["Malware"].([]malwareView); ok {
			http.Redirect(w, r, "/supply-chain?"+url.Values{"q": {m[0].Package}, "eco": {m[0].Ecosystem}}.Encode(), http.StatusFound)
			return
		}
		s.message(w, r, http.StatusNotFound, "Not Found", "No CVEs are recorded for this name.")
		return
	}
	data["Items"], data["Sort"], data["Path"] = items, sortName, r.URL.Path
	pageNav(r, data, page, total, browsePageSize)
	data["Inv"] = s.userMatches(r)
	s.render(w, r, http.StatusOK, "browse.html", data)
}

func (s Server) vendorPage(w http.ResponseWriter, r *http.Request) {
	raw := r.PathValue("vendor")
	v := search.NormName(raw)
	if !search.ValidName(v) {
		s.notFound(w, r)
		return
	}
	if v != raw {
		http.Redirect(w, r, vendorPath(v), http.StatusMovedPermanently)
		return
	}
	products, err := s.Store.VendorProducts(r.Context(), v, 200)
	if err != nil {
		s.dbError(w, r, "vendor products", err)
		return
	}
	type productLink struct {
		Name, URL string
		Count     int
	}
	links := make([]productLink, 0, len(products))
	for _, p := range products {
		if u := productPath(v, p.Name); u != "" {
			links = append(links, productLink{software(p.Name), u, p.Count})
		}
	}
	data := map[string]any{"PageTitle": v + " Vulnerabilities", "Heading": "Vendor: " + software(v), "Crumbs": []nameLink{{software(v), ""}}, "Products": links,
		"SearchHint": "vendor:" + v}
	s.browse(w, r, data, search.Query{Vendors: []string{v}})
}

func (s Server) productPage(w http.ResponseWriter, r *http.Request) {
	rawV, rawP := r.PathValue("vendor"), r.PathValue("product")
	v, p := search.NormName(rawV), search.NormName(rawP)
	if !search.ValidName(v) || !search.ValidName(p) {
		s.notFound(w, r)
		return
	}
	if v != rawV || p != rawP {
		http.Redirect(w, r, productPath(v, p), http.StatusMovedPermanently)
		return
	}
	data := map[string]any{"PageTitle": v + " " + p + " Vulnerabilities", "Heading": "Product: " + software(p), "Crumbs": []nameLink{{software(v), vendorPath(v)}, {software(p), ""}},
		"SearchHint": "vendor:" + v + " product:" + p}
	s.browse(w, r, data, search.Query{Vendors: []string{v}, Products: []string{p}})
}

func (s Server) packagePage(w http.ResponseWriter, r *http.Request) {
	eco, name := r.PathValue("ecosystem"), r.PathValue("name")
	if !validEcosystem(eco) || !search.ValidPackage(name) {
		s.notFound(w, r)
		return
	}
	if c := search.CanonicalEcosystem(eco); c != eco {
		http.Redirect(w, r, packagePath(c, name), http.StatusMovedPermanently)
		return
	}
	data := map[string]any{"PageTitle": name + " (" + eco + ") Vulnerabilities", "Heading": "Package: " + name, "Ecosystem": eco, "Crumbs": []nameLink{{eco, ""}, {name, ""}},
		"SearchHint": "package:" + eco + "/" + name}
	key := inventory.PackageKey(eco, name)
	if list, err := s.Store.MalwareForPackages(r.Context(), []string{key}); err != nil {
		log.Printf("package malware: %v", err)
	} else if len(list) > 0 {
		data["Malware"] = malwareViews(list, s.inventorySet(r), false)
	}
	s.browse(w, r, data, search.Query{Packages: []search.Package{{Ecosystem: eco, Name: name}}})
}

var dayRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// parseDay validates an archive day: real date between 1999 and tomorrow.
func (s Server) parseDay(v string) (time.Time, bool) {
	if !dayRe.MatchString(v) {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02", v)
	if err != nil || t.Year() < 1999 || t.After(s.now().AddDate(0, 0, 1)) {
		return time.Time{}, false
	}
	return t, true
}

type eventView struct {
	CVEID, Title, Time, Text string
}

// archiveEventPage is the number of changes listed per page of an archive day.
const archiveEventPage = 100

// archiveQuiet are event types left out of an archive day unless asked for:
// NVD tags patch references in bulk, so they would bury everything else.
var archiveQuiet = map[string]bool{"patch_available": true}

type typeChip struct {
	Label, URL string
	Count      int
	On         bool
}

func (s Server) archiveDay(w http.ResponseWriter, r *http.Request) {
	day, ok := s.parseDay(r.PathValue("day"))
	if !ok {
		s.notFound(w, r)
		return
	}
	d, next := day.Format("2006-01-02"), day.AddDate(0, 0, 1).Format("2006-01-02")
	q := r.URL.Query()
	page := pageParam(r)
	items, total, err := s.Store.ListHighRisk(r.Context(), store.ListFilter{All: true, PublishedOn: d, Sort: "score"}, page, browsePageSize)
	if err != nil {
		s.dbError(w, r, "archive", err)
		return
	}
	if pastEnd(w, r, page, total, browsePageSize) {
		return
	}
	counts, err := s.Store.EventTypeCounts(r.Context(), tz.Start(d), tz.End(d))
	if err != nil {
		s.dbError(w, r, "archive events", err)
		return
	}
	// ?type= picks one event type; "all" lists every type; by default the
	// quiet types are left out.
	sel := q.Get("type")
	known := sel == "all"
	for _, c := range counts {
		known = known || c.Type == sel
	}
	if !known {
		sel = ""
	}
	link := func(t string, evPage int) string {
		v := url.Values{}
		if t != "" {
			v.Set("type", t)
		}
		if p := q.Get("page"); p != "" && p != "1" {
			v.Set("page", p)
		}
		if evPage > 1 {
			v.Set("ev", strconv.Itoa(evPage))
		}
		if enc := v.Encode(); enc != "" {
			return r.URL.Path + "?" + enc + "#changes"
		}
		return r.URL.Path + "#changes"
	}
	var types []string
	eventTotal, shown, quiet := 0, 0, 0
	chips := []typeChip{}
	for _, c := range counts {
		eventTotal += c.Count
		switch {
		case sel == c.Type:
			shown = c.Count
			types = []string{c.Type}
		case sel == "all":
			shown += c.Count
		case sel == "" && !archiveQuiet[c.Type]:
			shown += c.Count
			types = append(types, c.Type)
		}
		if archiveQuiet[c.Type] {
			quiet += c.Count
		}
		label := notify.EventLabels[c.Type]
		if label == "" {
			label = c.Type
		}
		chips = append(chips, typeChip{label, link(c.Type, 1), c.Count, sel == c.Type})
	}
	if sel == "all" {
		types = nil
	}
	evPage, _ := strconv.Atoi(q.Get("ev"))
	evPage = max(evPage, 1)
	var events []store.DayEvent
	if shown > 0 {
		events, err = s.Store.ListEventsBetween(r.Context(), tz.Start(d), tz.End(d), types, archiveEventPage, (evPage-1)*archiveEventPage)
		if err != nil {
			s.dbError(w, r, "archive events", err)
			return
		}
	}
	views := make([]eventView, 0, len(events))
	for _, e := range events {
		title := e.Title
		if title == e.CVEID {
			title = ""
		}
		at := e.CreatedAt
		if t := parseTime(at); !t.IsZero() {
			at = t.In(tz.Zone).Format("15:04")
		}
		views = append(views, eventView{e.CVEID, title, at, readableEvent(e.Event)})
	}
	data := map[string]any{"PageTitle": "Vulnerabilities on " + d, "Day": d, "Items": items, "Events": views,
		"EventTotal": eventTotal, "EventShown": shown, "Chips": chips, "Type": sel, "Quiet": quiet,
		"DefaultURL": link("", 1), "AllURL": link("all", 1)}
	if sel == "" && quiet > 0 {
		data["QuietURL"] = link("patch_available", 1)
	}
	if evPage > 1 {
		data["EvPrev"] = link(sel, evPage-1)
	}
	if evPage*archiveEventPage < shown {
		data["EvNext"] = link(sel, evPage+1)
	}
	data["EvFrom"], data["EvTo"] = (evPage-1)*archiveEventPage+1, (evPage-1)*archiveEventPage+len(views)
	data["PrevDay"] = "/archive/" + day.AddDate(0, 0, -1).Format("2006-01-02")
	if _, ok := s.parseDay(next); ok && d < tz.Day(s.now()) {
		data["NextDay"] = "/archive/" + next
	}
	pageNav(r, data, page, total, browsePageSize)
	data["Inv"] = s.userMatches(r)
	s.render(w, r, http.StatusOK, "archive_day.html", data)
}

func (s Server) archiveIndex(w http.ResponseWriter, r *http.Request) {
	today, _ := time.Parse(time.DateOnly, tz.Day(s.now()))
	from, to := today.AddDate(0, 0, -59).Format("2006-01-02"), today.Format("2006-01-02")
	days, err := s.Store.ArchiveDays(r.Context(), from, to)
	if err != nil {
		s.dbError(w, r, "archive index", err)
		return
	}
	days = everyDay(days, today, 60)
	maxPub := 1
	for _, d := range days {
		maxPub = max(maxPub, d.Published)
	}
	s.render(w, r, http.StatusOK, "archive.html", map[string]any{"PageTitle": "Archive", "Days": days, "Today": today.Format("2006-01-02"), "MaxPublished": maxPub})
}

// everyDay fills the days without activity, newest first, for the n days
// ending at last.
func everyDay(days []store.DayCount, last time.Time, n int) []store.DayCount {
	have := make(map[string]store.DayCount, len(days))
	for _, d := range days {
		have[d.Day] = d
	}
	out := make([]store.DayCount, 0, n)
	for i := range n {
		day := last.AddDate(0, 0, -i).Format("2006-01-02")
		d := have[day]
		d.Day = day
		out = append(out, d)
	}
	return out
}

// --- trending ---

var trendingWindows = map[string]int{"7": 7, "30": 30, "365": 365}

type attentionItem struct {
	store.HighRiskCVE
	Triggers []string `json:"triggers"`
	Whys     []why    `json:"-"`
}

type trending struct {
	Window         int             `json:"window_days"`
	Since          string          `json:"since"`
	KEVSince       string          `json:"kev_since"`
	AttentionTotal int             `json:"needs_attention_total"`
	Trending       []attentionItem `json:"trending"`
	NeedsAttention []attentionItem `json:"needs_attention"`
}

func triggers(c store.HighRiskCVE, since, kevSince string) []string {
	var out []string
	for _, w := range whys(c, since, kevSince) {
		out = append(out, w.Full)
	}
	return out
}

// why is one reason a CVE needs attention: a short badge, its colour and
// the full sentence (shown on hover).
type why struct{ Short, Date, Class, Full string }

func whys(c store.HighRiskCVE, since, kevSince string) []why {
	var out []why
	start := tz.Start(since)
	add := func(short, class, full, at string) {
		d := dateOnly(at)
		if t, err := time.Parse("2006-01-02", d); err == nil {
			d = t.Format("Jan 2")
		}
		out = append(out, why{short, d, class, full + " " + dateOnly(at)})
	}
	if c.KEVAdded != "" && c.KEVAdded >= kevSince {
		add("KEV", "kev", "Added to CISA KEV", c.KEVAdded)
	}
	if c.ITWSeen != "" && c.ITWSeen >= start {
		add("Exploited", "itw", "New exploited-in-the-wild report", c.ITWSeen)
	}
	if c.EPSSCrossed != "" && c.EPSSCrossed >= start {
		add("EPSS > 10%", "epss", "EPSS crossed 10% on", c.EPSSCrossed)
	}
	if c.ExploitSeen != "" && c.ExploitSeen >= start {
		add("New exploit", "exp", "New public exploit", c.ExploitSeen)
	}
	return out
}

func (s Server) loadTrending(r *http.Request) (*trending, bool, error) {
	v := r.URL.Query().Get("window")
	if v == "" {
		v = "7"
	}
	days, ok := trendingWindows[v]
	if !ok {
		return nil, false, nil
	}
	// "My inventory" narrows both lists to CVEs that touch the inventory.
	if r.URL.Query().Get("inv") == "1" {
		var ids []string
		if m := s.userMatches(r); m != nil {
			ids = m.IDs
		}
		t, err := s.computeTrending(r.Context(), days, true, ids)
		return t, true, err
	}
	if days == overviewDays {
		o, err := s.overview(r.Context())
		if err != nil {
			return nil, true, err
		}
		return o.trending, true, nil
	}
	t, err := s.computeTrending(r.Context(), days, false, nil)
	return t, true, err
}

func (s Server) computeTrending(ctx context.Context, days int, onlyIDs bool, ids []string) (*trending, error) {
	now := s.now()
	since := now.AddDate(0, 0, -days).Format("2006-01-02")
	// KEV additions are rare, so they count for at least 30 days.
	kevSince := min(since, now.AddDate(0, 0, -30).Format("2006-01-02"))
	t := &trending{Window: days, Since: since, KEVSince: kevSince, Trending: []attentionItem{}, NeedsAttention: []attentionItem{}}
	att, attTotal, err := s.Store.ListHighRisk(ctx, store.ListFilter{All: true, AttentionSince: since, AttentionKEVSince: kevSince, Sort: "score", OnlyIDs: onlyIDs, IDs: ids}, 1, 50)
	if err != nil {
		return nil, err
	}
	t.AttentionTotal = attTotal
	shown := map[string]bool{}
	for _, c := range att {
		shown[c.ID] = true
		t.NeedsAttention = append(t.NeedsAttention, attentionItem{HighRiskCVE: c, Triggers: triggers(c, since, kevSince), Whys: whys(c, since, kevSince)})
	}
	// The activity list leaves out what "needs attention" already shows.
	items, _, err := s.Store.ListHighRisk(ctx, store.ListFilter{All: true, ActiveSince: since, Sort: "score", OnlyIDs: onlyIDs, IDs: ids}, 1, 100)
	if err != nil {
		return nil, err
	}
	for _, c := range items {
		if !shown[c.ID] && len(t.Trending) < 50 {
			t.Trending = append(t.Trending, attentionItem{HighRiskCVE: c, Triggers: triggers(c, since, kevSince), Whys: whys(c, since, kevSince)})
		}
	}
	return t, nil
}

func (s Server) trendingPage(w http.ResponseWriter, r *http.Request) {
	t, ok, err := s.loadTrending(r)
	if !ok {
		s.message(w, r, http.StatusNotFound, "Not Found", "The window must be 7, 30 or 365 days.")
		return
	}
	if err != nil {
		s.dbError(w, r, "trending", err)
		return
	}
	s.render(w, r, http.StatusOK, "trending.html", map[string]any{"PageTitle": fmt.Sprintf("Trending Vulnerabilities (%d Days)", t.Window), "T": t,
		"Windows": []int{7, 30, 365}, "Inv": s.userMatches(r), "InvOn": r.URL.Query().Get("inv") == "1"})
}
