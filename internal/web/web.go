package web

import (
	"crypto/sha256"
	"database/sql"
	"dune/internal/account"
	"dune/internal/notify"
	"dune/internal/ratelimit"
	dscore "dune/internal/score"
	"dune/internal/search"
	"dune/internal/source/nvd"
	"dune/internal/store"
	"dune/internal/tz"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed templates/*.html static/*
var assets embed.FS

type Server struct {
	Store   store.Store
	BaseURL string
	// ClientIPHeader names a header set by a trusted reverse proxy
	// (e.g. CF-Connecting-IP). Empty means use the TCP peer address.
	ClientIPHeader string
	// LoginLimit limits sign-in attempts per client IP and LoginTotal across
	// the site; accounts are also locked after repeated wrong passwords.
	// TestLimit limits test notifications per user.
	LoginLimit, LoginTotal, TestLimit *ratelimit.Limiter

	Accounts account.Store
	Notifier *notify.Notifier
	// Overview keeps the overview's numbers between requests (see KeepWarm);
	// nil computes them on every request.
	Overview *OverviewCache
	// Now overrides the clock (tests); nil means time.Now.
	Now func() time.Time
}

// static renders a template that needs only the layout fields.
func (s Server) static(name, title string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.render(w, r, http.StatusOK, name, map[string]any{"PageTitle": title})
	}
}

// cssVersion busts the immutable cache when a stylesheet or script changes.
var cssVersion = func() string {
	b, _ := assets.ReadFile("static/app.css")
	for _, f := range []string{"static/pages.css", "static/alert.js", "static/inventory.js", "static/menu.js", "static/password.js", "static/icon.svg"} {
		js, _ := assets.ReadFile(f)
		b = append(b, js...)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:6])
}()

var pages = template.Must(template.New("").Funcs(template.FuncMap{"cssVersion": func() string { return cssVersion }, "ago": ago, "thousands": thousands, "reasonLabel": reasonLabel, "dict": dict, "invHits": invHitsOf, "initial": initial, "lower": strings.ToLower, "sourceName": sourceName, "longDate": longDate, "dateOnly": dateOnly, "dateTime": dateTime, "score": score, "pct": pct, "join": func(v []string) string { return strings.Join(v, ", ") }, "scoreInt": scoreInt, "scoreTier": scoreTier, "cvssTier": cvssTier, "badgeClass": badgeClass, "packagePath": packagePath, "vectorParts": vectorParts, "software": software, "softwareMore": softwareMore, "softwareTitle": softwareTitle, "inventoryLine": inventoryLine, "head": head, "tail": tail, "shortDate": shortDate, "num": func(v float64) string {
	if v == 0 {
		return ""
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}}).ParseFS(assets, "templates/*.html"))

// dateOnly is the display-zone day of a timestamp; plain dates stay as they are.
func dateOnly(value string) string {
	if _, err := time.Parse(time.DateOnly, value); err == nil {
		return value
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04Z07:00", "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05.999999999"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return tz.Day(parsed)
		}
	}
	return value
}

func dateTime(value string) string {
	// Timestamps without a zone (NVD) are UTC; they are shown in the display zone.
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04Z07:00", "2006-01-02T15:04:05.999999999", "2006-01-02T15:04"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return tz.Stamp(parsed)
		}
	}
	return value
}

type timelineEvent struct{ CreatedAt, Text string }
type exploitView struct {
	store.Exploit
	Safe     bool
	LinkText string
}

func readableEvent(e store.Event) string {
	var p map[string]any
	_ = json.Unmarshal([]byte(e.Payload), &p)
	switch e.Type {
	case "kev_added":
		return "Added to CISA KEV"
	case "new_cve":
		return "Published (new CVE)"
	case "epss_jump":
		if v, ok := p["score"].(float64); ok {
			return "EPSS jumped to " + dscore.Percent(v)
		}
	case "high_risk_added":
		return "Marked high risk"
	case "poc_published":
		if p["confidence"] == "unverified" {
			return "Public PoC published (unverified, GitHub)"
		}
		return "Public PoC published"
	case "exploited_in_wild":
		return "Reported exploited in the wild"
	case "exp_published":
		return "Public exploit published"
	case "patch_available":
		return "Patch reference added"
	case "cvss_changed":
		if a, ok := p["old"].(float64); ok {
			if b, ok := p["new"].(float64); ok {
				return fmt.Sprintf("CVSS %.1f → %.1f", a, b)
			}
		}
		return "CVSS changed"
	case "cve_updated":
		if a, ok := p["old_cvss"].(float64); ok {
			if b, ok := p["new_cvss"].(float64); ok {
				return fmt.Sprintf("CVSS %.1f → %.1f", a, b)
			}
		}
	}
	return strings.ReplaceAll(strings.ReplaceAll(e.Type, "_", " "), "  ", " ")
}

func (s Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	static, _ := fs.Sub(assets, "static")
	files := http.FileServer(http.FS(static))
	mux.Handle("/static/", http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		info, err := fs.Stat(static, name)
		if err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		files.ServeHTTP(w, r)
	})))

	pages := http.NewServeMux()
	// Public: only the sign-in flow.
	pages.HandleFunc("GET /login", s.loginPage)
	pages.HandleFunc("POST /login", s.loginSubmit)
	// Everything else needs a signed-in user.
	in := func(pattern string, h http.HandlerFunc) { pages.HandleFunc(pattern, s.requireUser(h)) }
	in("GET /{$}", s.dashboard)
	in("GET /high-risk", s.list)
	in("GET /cves", s.list)
	in("GET /cve/{id}", s.detail)
	in("GET /trending", s.trendingPage)
	in("GET /vendor/{vendor}", s.vendorPage)
	in("GET /vendor/{vendor}/{product}", s.productPage)
	in("GET /package/{ecosystem}/{name...}", s.packagePage)
	in("GET /archive", s.archiveIndex)
	in("GET /archive/{day}", s.archiveDay)
	in("GET /news", s.news)
	in("GET /supply-chain", s.supplyChain)
	in("POST /logout", s.logout)
	in("POST /theme", s.toggleTheme)
	in("GET /account", s.accountPage)
	in("GET /account/password", s.passwordPage)
	in("POST /account/password", s.passwordSubmit)
	in("GET /notifications", s.notificationsPage)
	// Alerts and the inventory are shared: admins change them, others look.
	edit := func(pattern string, h http.HandlerFunc) { pages.HandleFunc(pattern, s.requireEditor(h)) }
	edit("GET /subscriptions/new", s.newSub)
	edit("POST /subscriptions", s.createSub)
	in("GET /subscriptions/{id}", s.editSub)
	edit("POST /subscriptions/{id}", s.updateSub)
	edit("POST /subscriptions/{id}/delete", s.deleteSub)
	edit("POST /subscriptions/{id}/test", s.testSub)
	edit("POST /subscriptions/{id}/toggle", s.toggleSub)
	in("GET /inventory", s.inventoryPage)
	edit("POST /inventory/import", s.inventoryImport)
	edit("POST /inventory/delete", s.inventoryDelete)
	pages.HandleFunc("GET /about", s.requireAdmin(s.static("about.html", "About")))
	pages.HandleFunc("GET /admin", s.requireAdmin(s.adminPage))
	pages.HandleFunc("POST /admin/risk", s.requireAdmin(s.adminMark))
	pages.HandleFunc("POST /admin/users", s.requireAdmin(s.adminUserCreate))
	pages.HandleFunc("POST /admin/users/action", s.requireAdmin(s.adminUserAction))
	pages.HandleFunc("POST /admin/risk/remove", s.requireAdmin(s.adminUnmark))
	in("/", func(w http.ResponseWriter, r *http.Request) {
		s.message(w, r, http.StatusNotFound, "Page Not Found", "The page you asked for does not exist.")
	})
	mux.Handle("/", s.withSession(pages))
	return headers(mux, s.BaseURL)
}

func (s Server) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	path := r.URL.Path // /high-risk or /cves
	minCVSS := 0.0
	switch q.Get("cvss") {
	case "4", "7", "9":
		minCVSS, _ = strconv.ParseFloat(q.Get("cvss"), 64)
	}
	f := store.ListFilter{Query: q.Get("q"), Vendor: strings.TrimSpace(q.Get("vendor")), Product: strings.TrimSpace(q.Get("product")), MinCVSS: minCVSS, Since: q.Get("since"), Until: q.Get("until"), Badge: q.Get("badge"), All: path == "/cves", Sort: listSort(q.Get("sort"))}
	// The overview's KEV cards link here with the dates they count by.
	if v := q.Get("kev_since"); isoDay(v) {
		f.KEVSince = v
	}
	kevDue := kevDueDays(q)
	if kevDue > 0 {
		now := s.now()
		f.KEVDueFrom, f.KEVDueBefore = now.Format("2006-01-02"), now.AddDate(0, 0, kevDue).Format("2006-01-02")
	}
	inv := s.userMatches(r)
	if q.Get("inv") == "1" {
		f.OnlyIDs = true
		if inv != nil {
			f.IDs = inv.IDs
		}
	}
	items, total, err := s.Store.ListHighRisk(r.Context(), f, page, 50)
	if err != nil {
		http.Error(w, "database error", 500)
		return
	}
	if pastEnd(w, r, page, total, 50) {
		return
	}
	pagesCount := max((total+49)/50, 1)
	data := map[string]any{"Path": path, "Items": items, "Total": total, "Page": page, "Pages": pagesCount, "Since": f.Since, "Until": f.Until, "Badge": f.Badge, "Vendor": f.Vendor, "Product": f.Product, "CVSS": q.Get("cvss"), "Query": f.Query, "All": f.All, "Sort": f.Sort, "Badges": []map[string]string{{"Value": "kev", "Label": "KEV"}, {"Value": "itw", "Label": "Exploited in the wild"}, {"Value": "exp", "Label": "EXP"}, {"Value": "poc", "Label": "PoC"}, {"Value": "nuclei", "Label": "Nuclei template"}, {"Value": "patch", "Label": "Patch"}}}
	data["InvOn"], data["Inv"] = f.OnlyIDs, inv
	data["KEVSince"], data["KEVDue"] = f.KEVSince, kevDue
	if inv != nil {
		data["InvCount"] = len(inv.IDs)
		if !f.All {
			// The high-risk list shows how many of them are high risk.
			if data["InvCount"], err = s.Store.CountHighRisk(r.Context(), inv.IDs); err != nil {
				http.Error(w, "database error", 500)
				return
			}
		}
	}
	toggle := url.Values{}
	for k, v := range q {
		if k != "page" && k != "inv" {
			toggle[k] = v
		}
	}
	if !f.OnlyIDs {
		toggle.Set("inv", "1")
	}
	data["InvToggle"] = path
	if enc := toggle.Encode(); enc != "" {
		data["InvToggle"] = path + "?" + enc
	}
	data["Active"], data["Filtered"] = activeFilters(path, q, data["Badges"].([]map[string]string))
	// "Create alert" carries the vendor, product and CVSS filters over.
	alert := url.Values{}
	for from, to := range map[string]string{"vendor": "vendors", "product": "products", "cvss": "cvss"} {
		if v := strings.TrimSpace(q.Get(from)); v != "" {
			alert.Set(to, v)
		}
	}
	data["AlertURL"] = "/subscriptions/new"
	if len(alert) > 0 {
		data["AlertURL"] = "/subscriptions/new?" + alert.Encode()
		data["AlertFromFilters"] = true
	}
	base := url.Values{}
	for k, v := range q {
		if k != "page" && k != "all" {
			base[k] = v
		}
	}
	if page > 1 {
		base.Set("page", strconv.Itoa(page-1))
		data["Prev"] = path + "?" + base.Encode()
	}
	if page < pagesCount {
		base.Set("page", strconv.Itoa(page+1))
		data["Next"] = path + "?" + base.Encode()
	}
	data["PageTitle"] = "High-Risk Vulnerabilities"
	if f.All {
		data["PageTitle"] = "All CVEs"
	}
	s.render(w, r, http.StatusOK, "list.html", data)
}
func (s Server) detail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if store.IsMalwareID(id) {
		http.Redirect(w, r, "/supply-chain?q="+url.QueryEscape(id), http.StatusFound)
		return
	}
	if !store.ValidCVEID(id) {
		s.message(w, r, http.StatusNotFound, "Not Found", "That is not a CVE identifier.")
		return
	}
	c, err := s.Store.GetCVE(r.Context(), id)
	if err != nil {
		if err == sql.ErrNoRows {
			s.message(w, r, http.StatusNotFound, "Not Found", id+" is not in the database yet.")
			return
		}
		log.Printf("load CVE %s: %v", id, err)
		http.Error(w, "database error", http.StatusInternalServerError)
		return
	}
	events, err := s.Store.ListEvents(r.Context(), id)
	if err != nil {
		http.Error(w, "database error", 500)
		return
	}
	exploits, err := s.Store.ListExploits(r.Context(), id)
	if err != nil {
		http.Error(w, "database error", 500)
		return
	}
	kev, err := s.Store.GetKEV(r.Context(), id)
	if err != nil && err != sql.ErrNoRows {
		http.Error(w, "database error", 500)
		return
	}
	risk, err := s.Store.GetRisk(r.Context(), id)
	if err != nil && err != sql.ErrNoRows {
		http.Error(w, "database error", 500)
		return
	}
	type link struct {
		URL  string
		Safe bool
	}
	groups := []struct {
		Name  string
		Links []link
	}{{"Patch", nil}, {"Advisory", nil}, {"Exploit", nil}}
	for _, ref := range c.References {
		g := 1
		for _, tag := range ref.Tags {
			t := strings.ToLower(tag)
			if strings.Contains(t, "patch") {
				g = 0
			}
			if strings.Contains(t, "exploit") || strings.Contains(t, "poc") {
				g = 2
			}
		}
		u, err := url.Parse(ref.URL)
		safe := err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
		groups[g].Links = append(groups[g].Links, link{ref.URL, safe})
	}
	formattedEvents := timeline(c, events, kev, risk)
	exploitViews := make([]exploitView, 0, len(exploits))
	for _, x := range exploits {
		u, e := url.Parse(x.URL)
		linkText := x.Kind + " · " + x.Source
		if e == nil {
			linkText = exploitName(x, u)
		}
		exploitViews = append(exploitViews, exploitView{Exploit: x, Safe: e == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "", LinkText: linkText})
	}
	signals, err := s.Store.ListSignals(r.Context(), id)
	if err != nil {
		http.Error(w, "database error", 500)
		return
	}
	advisories, err := s.Store.ListAdvisories(r.Context(), id)
	if err != nil {
		http.Error(w, "database error", 500)
		return
	}
	affected, err := s.Store.ListAffected(r.Context(), id)
	if err != nil {
		http.Error(w, "database error", 500)
		return
	}
	history, err := nvd.ListHistory(r.Context(), s.Store, id)
	if err != nil {
		http.Error(w, "database error", 500)
		return
	}
	sc, err := s.Store.GetScore(r.Context(), id)
	if err != nil {
		http.Error(w, "database error", 500)
		return
	}
	// Until NVD maps the CVE, show the vendors and products its CNA wrote.
	shownVendors, shownProducts := c.Vendors, c.Products
	if len(shownVendors) == 0 && len(shownProducts) == 0 {
		shownVendors, shownProducts = c.CNAVendors, c.CNAProducts
	}
	if sc != nil {
		sc.Components = scoreComponentsView(sc.Components)
	}
	data := map[string]any{"Score": sc, "VendorLinks": vendorLinks(shownVendors), "ProductLinks": productLinks(shownVendors, store.RankProducts(shownProducts, c.Title, c.Description)), "Signals": signalViews(signals), "Advisories": advisoryViews(advisories), "Affected": affected, "History": history, "CVE": c, "Events": formattedEvents, "Groups": groups, "Exploits": exploitViews, "KEV": kev, "Risk": risk}
	// The alert button on the page is prefilled with the CVE's vendor.
	data["AlertVendor"] = ""
	if len(shownVendors) > 0 {
		if v := search.NormName(shownVendors[0]); search.ValidName(v) {
			data["AlertVendor"] = v
		}
	}
	if st := state(r); st != nil && st.session != nil {
		data["InvHits"], data["InvAdd"], data["InvCount"] = s.cveInventory(r.Context(), st.session.Owner, c.ID, shownVendors, shownProducts)
		data["InvAdded"] = r.URL.Query().Get("inv") == "added"
	}
	data["PageTitle"] = c.ID
	if c.Title != "" && c.Title != c.ID {
		data["PageTitle"] = c.ID + ": " + c.Title
	}
	// The heading repeats the description's first words when the title was
	// cut from it; then the CVE id is the heading and the description follows.
	data["Heading"] = c.ID
	if c.Title != "" && c.Title != c.ID && !titleFromDescription(c.Title, c.Description) {
		data["Heading"] = c.Title
	}
	// Breadcrumb and sidebar follow the list the CVE belongs to.
	data["Nav"], data["Crumb"], data["CrumbURL"] = "all", "All CVEs", "/cves"
	if risk != nil && risk.High {
		data["Nav"], data["Crumb"], data["CrumbURL"] = "risk", "High risk", "/high-risk"
	}
	s.render(w, r, http.StatusOK, "detail.html", data)
}

// exploitName is the link text of an exploit: the Exploit-DB entry, the
// Metasploit module or the GitHub repository.
func exploitName(x store.Exploit, u *url.URL) string {
	path := strings.Trim(strings.TrimSuffix(u.Path, ".git"), "/")
	if x.Source == "exploitdb" {
		if id := path[strings.LastIndex(path, "/")+1:]; id != "" {
			return "Exploit-DB " + id
		}
	}
	if x.Source == "metasploit" {
		if _, module, ok := strings.Cut(path, "/modules/"); ok && module != "" {
			return "Metasploit " + strings.TrimSuffix(module, ".rb")
		}
	}
	if strings.EqualFold(u.Hostname(), "github.com") {
		if parts := strings.Split(path, "/"); len(parts) >= 2 {
			return parts[0] + "/" + parts[1]
		}
	}
	return x.Kind + " · " + x.Source
}

// titleFromDescription reports whether a title is the start of the
// description (NVD records without a CNA title), cut or whole.
func titleFromDescription(title, desc string) bool {
	t := strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(title), "…"), "..."))
	return t != "" && strings.HasPrefix(strings.TrimSpace(desc), t)
}

// timeline merges the recorded events with the dates the CVE record itself
// carries (published, KEV added, high risk since) when no event covers them,
// e.g. for CVEs that were already known when the event log started.
func timeline(c *store.CVE, events []store.Event, kev *store.KEV, risk *store.Risk) []timelineEvent {
	have := map[string]bool{}
	out := make([]timelineEvent, 0, len(events)+3)
	for _, e := range events {
		have[e.Type] = true
		out = append(out, timelineEvent{e.CreatedAt, readableEvent(e)})
	}
	if !have["new_cve"] && c.Published != "" {
		out = append(out, timelineEvent{c.Published, "Published"})
	}
	if !have["kev_added"] && kev != nil && kev.DateAdded != "" {
		out = append(out, timelineEvent{kev.DateAdded, "Added to CISA KEV"})
	}
	if !have["high_risk_added"] && risk != nil && risk.High && risk.Since != "" {
		out = append(out, timelineEvent{risk.Since, "Marked high risk"})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

// scoreComponentsView names the fix component by what is known: "No fix
// yet" only scores when a vendor says so; otherwise it is the fix status.
func scoreComponentsView(in []dscore.Component) []dscore.Component {
	out := make([]dscore.Component, len(in))
	copy(out, in)
	for i := range out {
		if out[i].Name == "No fix yet" && out[i].Points == 0 {
			out[i].Name = "Fix status"
		}
	}
	return out
}

// software is a CPE-style vendor or product name for display: "cloud_foundation"
// reads "cloud foundation", without CPE escapes.
func software(name string) string {
	return strings.TrimSpace(strings.NewReplacer("_", " ", `\`, "").Replace(name))
}

// head and tail split a list for display: the first n items stay visible,
// the rest go into a "show more" block. A rest of one or two items is not
// worth hiding, so head then keeps the whole list.
func head(n int, list any) any { return split(n, list, true) }
func tail(n int, list any) any { return split(n, list, false) }

func split(n int, list any, first bool) any {
	v := reflect.ValueOf(list)
	if !v.IsValid() || v.Kind() != reflect.Slice {
		return nil
	}
	if v.Len() <= n+2 {
		n = v.Len()
	}
	if first {
		return v.Slice(0, n).Interface()
	}
	return v.Slice(n, v.Len()).Interface()
}

// pastEnd redirects a page number beyond the last page to the last page.
func pastEnd(w http.ResponseWriter, r *http.Request, page, total, size int) bool {
	last := max((total+size-1)/size, 1)
	if page <= last {
		return false
	}
	q := r.URL.Query()
	q.Set("page", strconv.Itoa(last))
	http.Redirect(w, r, r.URL.Path+"?"+q.Encode(), http.StatusFound)
	return true
}

// vectorParts splits a CVSS vector after each "/" so it wraps between metrics.
func vectorParts(v string) []string {
	parts := strings.SplitAfter(v, "/")
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return parts
}

func headers(next http.Handler, baseURL string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		if strings.HasPrefix(strings.ToLower(baseURL), "https://") {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

type nameLink struct{ Name, URL string }

func vendorLinks(vendors []string) []nameLink {
	out := make([]nameLink, 0, len(vendors))
	for _, v := range vendors {
		out = append(out, nameLink{software(v), vendorPath(v)})
	}
	return out
}

// productLinks links products to /vendor/{v}/{p} when the CVE names exactly
// one vendor; with several vendors the pairing is unknown.
func productLinks(vendors, products []string) []nameLink {
	out := make([]nameLink, 0, len(products))
	for _, p := range products {
		l := nameLink{Name: software(p)}
		if len(vendors) == 1 {
			l.URL = productPath(vendors[0], p)
		}
		out = append(out, l)
	}
	return out
}

type linkedView struct {
	Label, Detail, URL string
	Safe               bool
}

func safeURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

var signalSources = map[string]string{"p0itw": "Project Zero 0day ITW", "euvd": "ENISA EUVD", "enisa": "ENISA KEV (EU CSIRTs)", "circl": "CIRCL KEV", "msrc": "Microsoft MSRC", "vulnrichment": "CISA Vulnrichment (SSVC)", "nuclei": "Nuclei template", "pan": "Palo Alto Networks PSIRT", "fortinet": "Fortinet PSIRT", "cisco": "Cisco PSIRT"}

func signalViews(in []store.Signal) []linkedView {
	out := []linkedView{}
	// CISA's SSVC decision and its "exploited" signal are one fact: show the
	// SSVC row only, labelled as exploitation when SSVC says "active".
	ssvc := false
	for _, g := range in {
		ssvc = ssvc || (g.Kind == "ssvc" && g.Source == "vulnrichment")
	}
	for _, g := range in {
		if ssvc && g.Kind == "itw" && g.Source == "vulnrichment" {
			continue
		}
		label := signalSources[g.Source]
		if label == "" {
			label = g.Source
		}
		detail := g.Value
		switch g.Kind {
		case "itw":
			label = "Exploited in the wild — " + label
		case "ssvc":
			var v struct {
				Exploitation    string `json:"exploitation"`
				Automatable     string `json:"automatable"`
				TechnicalImpact string `json:"technical_impact"`
			}
			if json.Unmarshal([]byte(g.Value), &v) != nil || v.Exploitation == "" {
				continue
			}
			label = "CISA SSVC"
			if strings.EqualFold(v.Exploitation, "active") {
				label = "Exploited in the wild — CISA SSVC"
			}
			detail = fmt.Sprintf("Exploitation: %s · Automatable: %s · Technical impact: %s", v.Exploitation, v.Automatable, v.TechnicalImpact)
		case "poc_hint":
			continue
		case "euvd_id":
			label = "ENISA EUVD"
		case "nuclei":
			label = "Nuclei template (mass-scannable)"
		}
		out = append(out, linkedView{label, detail, g.URL, safeURL(g.URL)})
	}
	return out
}

var advisorySources = map[string]string{"msrc": "Microsoft", "ghsa": "GitHub Advisory", "redhat": "Red Hat", "redhat-vex": "Red Hat VEX", "suse-vex": "SUSE VEX", "ubuntu-vex": "Ubuntu VEX", "siemens": "Siemens ProductCERT", "cisa-ics": "CISA ICS", "jvn": "JVN", "certcc": "CERT/CC", "ms-isac": "MS-ISAC", "fulldisclosure": "Full Disclosure", "pan": "Palo Alto Networks", "fortinet": "Fortinet", "cisco": "Cisco", "ncsc-nl": "NCSC-NL", "bsi": "BSI CERT-Bund", "cert-fr": "CERT-FR", "cert-fr-avis": "CERT-FR"}

func advisoryViews(in []store.Advisory) []linkedView {
	out := []linkedView{}
	for _, a := range in {
		label := advisorySources[a.Source]
		if label == "" {
			label = a.Source
		}
		detail := a.ID
		if a.Title != "" && a.Title != a.ID {
			detail += " — " + a.Title
		}
		if a.Status != "" {
			detail += " (" + a.Status + ")"
		}
		out = append(out, linkedView{label, detail, a.URL, safeURL(a.URL)})
	}
	return out
}

// listSort accepts sort=score; anything else is the default order (newest published first).
func listSort(v string) string {
	if v == "score" {
		return "score"
	}
	return ""
}

// scoreInt formats an optional integer score ("" when nil).
func scoreInt(v *int) string {
	if v == nil {
		return ""
	}
	return strconv.Itoa(*v)
}

// scoreTier maps a 0–100 Dune score (int or *int) to a CSS modifier.
func scoreTier(v any) string {
	var n int
	switch x := v.(type) {
	case int:
		n = x
	case *int:
		if x == nil {
			return "none"
		}
		n = *x
	default:
		return "none"
	}
	switch {
	case n >= 80:
		return "crit"
	case n >= 60:
		return "high"
	case n >= 40:
		return "med"
	}
	return "low"
}

// cvssTier maps a CVSS base score to the NVD severity bands.
func cvssTier(v *float64) string {
	switch {
	case v == nil:
		return "none"
	case *v >= 9:
		return "crit"
	case *v >= 7:
		return "high"
	case *v >= 4:
		return "med"
	}
	return "low"
}

var badgeClasses = map[string]string{"KEV": "kev", "ITW": "itw", "EXP": "exp", "PoC": "poc", "Nuclei": "nuclei", "Patch": "patch"}

// badgeClass gives each badge/trigger its colour; unknown labels are neutral.
func badgeClass(label string) string {
	if c := badgeClasses[label]; c != "" {
		return c
	}
	l := strings.ToLower(label)
	switch {
	case strings.Contains(l, "kev"):
		return "kev"
	case strings.Contains(l, "wild") || strings.Contains(l, "itw"):
		return "itw"
	case strings.Contains(l, "exploit"):
		return "exp"
	case strings.Contains(l, "epss"):
		return "epss"
	}
	return "plain"
}

// score formats an optional score with the given decimals ("" when nil).
func score(decimals int, v *float64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatFloat(*v, 'f', decimals, 64)
}

// pct formats an optional 0–1 fraction as a percentage with one decimal.
func pct(v *float64) string {
	if v == nil {
		return ""
	}
	return dscore.Percent(*v)
}

// reasonLabels names the risk.Evaluate reason codes for display.
var reasonLabels = map[string]string{"kev": "CISA KEV", "p0itw": "Project Zero ITW", "euvd": "EUVD exploited", "enisa": "ENISA KEV", "circl": "CIRCL KEV", "msrc": "Microsoft: exploited", "ssvc": "CISA SSVC: active", "vendor": "Vendor PSIRT", "epss": "High EPSS", "cvss+poc": "Critical CVSS + exploit", "manual": "Marked by admin"}

func reasonLabel(code string) string {
	if l, ok := reasonLabels[code]; ok {
		return l
	}
	return code
}

// dict builds a map for passing several values to a sub-template.
func dict(kv ...any) map[string]any {
	m := make(map[string]any, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		if k, ok := kv[i].(string); ok {
			m[k] = kv[i+1]
		}
	}
	return m
}

// initial is the avatar letter for a username.
func initial(name string) string {
	for _, r := range name {
		return strings.ToUpper(string(r))
	}
	return "?"
}

var sourceNames = map[string]string{"certcc": "CERT/CC", "fulldisclosure": "Full Disclosure", "jvn": "JVN", "ms-isac": "MS-ISAC", "pan": "Palo Alto Networks", "fortinet": "Fortinet", "cisco": "Cisco", "cert-fr": "CERT-FR", "cert-fr-avis": "CERT-FR"}

// sourceName is the display name of an advisory feed.
func sourceName(v string) string {
	if n, ok := sourceNames[v]; ok {
		return n
	}
	return v
}

// longDate renders 2026-12-18 as "Thursday, 18 December 2026".
func longDate(v string) string {
	t, err := time.Parse("2006-01-02", v)
	if err != nil {
		return v
	}
	return t.Format("Monday, 2 January 2006")
}

// shortDate renders 2026-12-18 as "Fri, 18 Dec" (narrow screens).
func shortDate(v string) string {
	t, err := time.Parse("2006-01-02", v)
	if err != nil {
		return v
	}
	return t.Format("Mon, 2 Jan")
}

// softwareMore is how many products a list row leaves out: rows show one, so
// that every row has the same height.
func softwareMore(list []store.VendorProduct) int {
	n := len(list) - 1
	if n > 0 && list[n].More > 0 {
		n += list[n].More - 1
	}
	return n
}

// softwareTitle is the tooltip: the known names and how many more there are.
func softwareTitle(list []store.VendorProduct) string {
	var out []string
	for _, v := range list {
		if v.More > 0 {
			out = append(out, fmt.Sprintf("+%d more", v.More))
		} else {
			out = append(out, software(strings.TrimSpace(v.Vendor+" "+v.Product)))
		}
	}
	return strings.Join(out, ", ")
}

func isoDay(v string) bool {
	_, err := time.Parse("2006-01-02", v)
	return err == nil
}

// kevDueDays reads kev_due, the number of days ahead to look for CISA KEV due
// dates; 0 when it is missing or out of range.
func kevDueDays(q url.Values) int {
	if n, err := strconv.Atoi(q.Get("kev_due")); err == nil && n > 0 && n <= 365 {
		return n
	}
	return 0
}

// activeFilter is one applied list filter, with a link that removes it.
type activeFilter struct{ Label, Value, Remove string }

// activeFilters lists the applied filters of a list page in form order;
// each Remove link keeps the other filters and the sort, and drops the page.
func activeFilters(path string, q url.Values, badges []map[string]string) ([]activeFilter, bool) {
	cvssLabels := map[string]string{"4": "4.0+", "7": "7.0+", "9": "9.0+"}
	var out []activeFilter
	for _, f := range []struct{ key, label string }{{"q", "Keyword"}, {"vendor", "Vendor"}, {"product", "Product"}, {"cvss", "CVSS"}, {"badge", "Signal"}, {"since", "From"}, {"until", "To"}, {"kev_since", "Added to KEV since"}, {"kev_due", "KEV deadline"}, {"inv", "Only"}} {
		v := strings.TrimSpace(q.Get(f.key))
		if v == "" {
			continue
		}
		switch f.key {
		case "inv":
			if v != "1" {
				continue
			}
			v = "My inventory"
		case "kev_since":
			if !isoDay(v) {
				continue
			}
		case "kev_due":
			n := kevDueDays(q)
			if n == 0 {
				continue
			}
			v = fmt.Sprintf("next %d days", n)
		case "cvss":
			if v = cvssLabels[v]; v == "" {
				continue
			}
		case "badge":
			label := ""
			for _, b := range badges {
				if b["Value"] == v {
					label = b["Label"]
				}
			}
			if label == "" {
				continue
			}
			v = label
		}
		rest := url.Values{}
		for k, vals := range q {
			if k != f.key && k != "page" && k != "all" {
				rest[k] = vals
			}
		}
		link := path
		if enc := rest.Encode(); enc != "" {
			link += "?" + enc
		}
		out = append(out, activeFilter{f.label, v, link})
	}
	return out, len(out) > 0
}
