package web

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"dune/internal/account"
	"dune/internal/inventory"
	"dune/internal/netguard"
	"dune/internal/notify"
	"dune/internal/search"
	"dune/internal/tz"
)

const (
	sessionCookie = "vf_session"
	csrfCookie    = "vf_csrf"
	themeCookie   = "vf_theme"
)

type ctxKey struct{}

type reqState struct {
	session *account.Session
	token   string // raw session cookie
	csrf    string // token forms must echo
}

func state(r *http.Request) *reqState {
	if v, ok := r.Context().Value(ctxKey{}).(*reqState); ok {
		return v
	}
	return &reqState{}
}

func (s Server) secureCookies() bool {
	return strings.HasPrefix(strings.ToLower(s.BaseURL), "https://")
}

func (s Server) cookie(name, value string, maxAge time.Duration) *http.Cookie {
	c := &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: s.secureCookies(), SameSite: http.SameSiteLaxMode}
	if maxAge < 0 {
		c.MaxAge = -1
	} else {
		c.MaxAge = int(maxAge.Seconds())
	}
	return c
}

// withSession loads the session (if any) and a CSRF token. Anonymous visitors
// get a double-submit CSRF cookie; signed-in users use the per-session token.
// Unsafe methods must carry a matching "csrf" form field.
func (s Server) withSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := &reqState{}
		if s.Accounts.DB != nil {
			if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
				if sess, err := s.Accounts.GetSession(r.Context(), c.Value); err == nil {
					st.session, st.token, st.csrf = &sess, c.Value, sess.CSRF
				}
			}
		}
		if st.session == nil {
			if c, err := r.Cookie(csrfCookie); err == nil && len(c.Value) >= 32 {
				st.csrf = c.Value
			} else if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Path == "/login" {
				// Only the sign-in form is anonymous.
				st.csrf = account.NewToken("")
				http.SetCookie(w, s.cookie(csrfCookie, st.csrf, 24*time.Hour))
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			limit := int64(64 << 10) // forms are small
			if r.URL.Path == "/inventory/import" {
				limit = inventory.MaxFileBytes + 256<<10
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			if !account.EqualCSRF(st.csrf, r.PostFormValue("csrf")) {
				// A sign-in form sent twice (double click, password manager):
				// the first one signed in and replaced the token.
				if st.session != nil && r.URL.Path == "/login" {
					http.Redirect(w, r, "/", http.StatusSeeOther)
					return
				}
				s.message(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, st)), http.StatusForbidden, "Form Expired", "The form was stale or did not come from this site. Go back, reload the page and try again.")
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, st)))
	})
}

func (s Server) requireUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := state(r).session
		if sess == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		// A one-time password only lets the user set a real one (or sign out).
		if sess.User.MustChange && r.URL.Path != "/account/password" && r.URL.Path != "/logout" {
			http.Redirect(w, r, "/account/password", http.StatusSeeOther)
			return
		}
		next(w, r)
	}
}

// requireEditor guards every change to the shared alerts and inventory.
func (s Server) requireEditor(next http.HandlerFunc) http.HandlerFunc {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request) {
		if !state(r).session.CanEdit() {
			s.message(w, r, http.StatusForbidden, "Admins Only", "Alerts and the inventory are managed by admins. You can view them, but not change them.")
			return
		}
		next(w, r)
	})
}

// render executes a page template with the common layout fields.
func (s Server) render(w http.ResponseWriter, r *http.Request, status int, name string, data map[string]any) {
	st := state(r)
	if st.session != nil {
		data["User"] = st.session.User
	}
	data["CSRF"] = st.csrf
	data["CanEdit"] = st.session != nil && st.session.CanEdit()
	if _, ok := data["Nav"]; !ok {
		data["Nav"] = navSection(r)
	}
	data["Here"] = r.URL.RequestURI()
	data["Theme"] = themeOf(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

func (s Server) message(w http.ResponseWriter, r *http.Request, status int, heading string, lines ...string) {
	s.render(w, r, status, "message.html", map[string]any{"PageTitle": heading, "Heading": heading, "Lines": lines})
}

func (s Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if state(r).session != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "login.html", map[string]any{"PageTitle": "Sign In"})
}

// allowLogin checks the per-IP limit first, so an address over its own limit
// does not use up the site-wide allowance and lock everyone else out.
func (s Server) allowLogin(ip string) bool {
	if s.LoginLimit != nil {
		if ok, _ := s.LoginLimit.Allow(ip); !ok {
			return false
		}
	}
	if s.LoginTotal != nil {
		if ok, _ := s.LoginTotal.Allow("all"); !ok {
			return false
		}
	}
	return true
}

func (s Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	name := strings.ToLower(strings.TrimSpace(r.PostFormValue("username")))
	fail := func(status int, msg string) {
		s.render(w, r, status, "login.html", map[string]any{"PageTitle": "Sign In", "Error": msg, "Username": name})
	}
	if !s.allowLogin(s.clientIP(r)) {
		fail(http.StatusTooManyRequests, "Too many sign-in attempts. Wait a few minutes and try again.")
		return
	}
	u, err := s.Accounts.Authenticate(r.Context(), name, r.PostFormValue("password"))
	switch {
	case errors.Is(err, account.ErrLocked):
		fail(http.StatusTooManyRequests, "This account is locked for 15 minutes after too many wrong passwords.")
		return
	case errors.Is(err, account.ErrBadCredentials):
		fail(http.StatusUnauthorized, "Wrong username or password.")
		return
	case err != nil:
		log.Printf("login: %v", err)
		fail(http.StatusInternalServerError, "Something went wrong. Try again later.")
		return
	}
	weak, err := s.Accounts.RequireStrong(r.Context(), u, r.PostFormValue("password"))
	if err != nil {
		log.Printf("login: %v", err)
		fail(http.StatusInternalServerError, "Something went wrong. Try again later.")
		return
	}
	tok, err := s.Accounts.CreateSession(r.Context(), u.ID)
	if err != nil {
		fail(http.StatusInternalServerError, "Something went wrong. Try again later.")
		return
	}
	http.SetCookie(w, s.cookie(sessionCookie, tok, account.SessionTTL))
	http.SetCookie(w, s.cookie(csrfCookie, "", -1))
	if weak {
		http.Redirect(w, r, "/account/password?why=rules", http.StatusSeeOther)
		return
	}
	if u.MustChange {
		http.Redirect(w, r, "/account/password", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s Server) passwordPage(w http.ResponseWriter, r *http.Request) {
	s.renderPassword(w, r, http.StatusOK, "")
}

func (s Server) renderPassword(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	s.render(w, r, status, "password.html", map[string]any{"PageTitle": "Change Password", "Error": errMsg, "Min": account.MinPassword, "Forced": state(r).session.User.MustChange, "Rules": r.URL.Query().Get("why") == "rules"})
}

func (s Server) passwordSubmit(w http.ResponseWriter, r *http.Request) {
	st := state(r)
	next := r.PostFormValue("new")
	if next != r.PostFormValue("confirm") {
		s.renderPassword(w, r, http.StatusBadRequest, "The two new passwords do not match.")
		return
	}
	if err := s.Accounts.ChangePassword(r.Context(), st.session.User, r.PostFormValue("current"), next, st.token); err != nil {
		s.renderPassword(w, r, http.StatusBadRequest, sentence(err.Error()))
		return
	}
	http.Redirect(w, r, "/account?changed=1", http.StatusSeeOther)
}

func (s Server) logout(w http.ResponseWriter, r *http.Request) {
	if st := state(r); st.token != "" {
		_ = s.Accounts.DeleteSession(r.Context(), st.token)
	}
	http.SetCookie(w, s.cookie(sessionCookie, "", -1))
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

type subView struct {
	account.Subscription
	MaskedTarget, FilterSummary, Stats string
	ChannelLabel                       string
	Scope                              []scopeChip
	More                               int
	Conds, Events                      []string
	Sent, Pending, Failed, Held        int
	LastSent                           string
}

// scopeChip is one thing an alert watches: the inventory, a vendor, a
// product or a keyword.
type scopeChip struct{ Kind, Label string }

const maxScopeChips = 8

// describe splits an alert's filters into what it watches, the conditions
// a CVE must meet and the events it reports, for the alerts list.
func describe(v *subView) {
	f := v.Filters
	if f.Inventory {
		v.Scope = append(v.Scope, scopeChip{"inv", "My inventory"})
	}
	for _, x := range f.Vendors {
		v.Scope = append(v.Scope, scopeChip{"vendor", x})
	}
	for _, x := range f.Products {
		v.Scope = append(v.Scope, scopeChip{"product", x})
	}
	for _, x := range f.Keywords {
		v.Scope = append(v.Scope, scopeChip{"keyword", x})
	}
	if len(v.Scope) > maxScopeChips {
		v.More = len(v.Scope) - maxScopeChips
		v.Scope = v.Scope[:maxScopeChips]
	}
	for _, x := range f.Exclude {
		v.Conds = append(v.Conds, "Not “"+x+"”")
	}
	if f.MinCVSS > 0 {
		v.Conds = append(v.Conds, fmt.Sprintf("CVSS ≥ %g", f.MinCVSS))
	}
	if f.MinEPSS > 0 {
		v.Conds = append(v.Conds, fmt.Sprintf("EPSS ≥ %.4g%%", f.MinEPSS*100))
	}
	if f.KEVOnly {
		v.Conds = append(v.Conds, "In CISA KEV")
	}
	if f.RequireExploit {
		v.Conds = append(v.Conds, "Has exploit")
	}
	for _, t := range f.EventTypes {
		if l := notify.EventLabels[t]; l != "" {
			v.Events = append(v.Events, l)
		} else {
			v.Events = append(v.Events, t)
		}
	}
	v.ChannelLabel = channelLabels[v.Channel]
	if v.ChannelLabel == "" {
		v.ChannelLabel = v.Channel
	}
}

func maskURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + "/…"
}

func summary(f account.Filters) string {
	var p []string
	add := func(label string, v []string) {
		if len(v) > 0 {
			p = append(p, label+": "+strings.Join(v, ", "))
		}
	}
	if f.Inventory {
		p = append(p, "my inventory")
	}
	add("vendor", f.Vendors)
	add("product", f.Products)
	add("keyword", f.Keywords)
	add("not", f.Exclude)
	if f.MinCVSS > 0 {
		p = append(p, fmt.Sprintf("CVSS ≥ %g", f.MinCVSS))
	}
	if f.MinEPSS > 0 {
		p = append(p, fmt.Sprintf("EPSS ≥ %.4g%%", f.MinEPSS*100))
	}
	if f.KEVOnly {
		p = append(p, "KEV only")
	}
	if f.RequireExploit {
		p = append(p, "has exploit")
	}
	if len(f.EventTypes) > 0 {
		p = append(p, "events: "+strings.Join(f.EventTypes, ", "))
	}
	if len(p) == 0 {
		return "everything"
	}
	return strings.Join(p, "; ")
}

func (s Server) accountPage(w http.ResponseWriter, r *http.Request) {
	flash := ""
	if r.URL.Query().Get("changed") == "1" {
		flash = "Password changed. Your other sessions were signed out."
	}
	s.renderAccount(w, r, flash, nil)
}

func (s Server) renderAccount(w http.ResponseWriter, r *http.Request, flash string, secret map[string]string) {
	owner := state(r).session.Owner
	subs, err := s.Accounts.ListSubscriptions(r.Context(), owner)
	if err != nil {
		s.message(w, r, 500, "Something Went Wrong", "Please try again later.")
		return
	}
	views := make([]subView, 0, len(subs))
	var active, sent7, failedAll int
	for _, sub := range subs {
		v := subView{Subscription: sub, MaskedTarget: maskURL(sub.Target), FilterSummary: summary(sub.Filters)}
		describe(&v)
		var last string
		// Both counts are scoped by user_id as well as the alert.
		_ = s.Store.DB.QueryRowContext(r.Context(), `SELECT COALESCE(SUM(d.status='sent'),0),COALESCE(SUM(d.status='pending'),0),COALESCE(SUM(d.status='failed'),0),COALESCE(MAX(d.sent_at),''),
			(SELECT count(*) FROM held_matches h JOIN subscriptions hs ON hs.id=h.subscription_id WHERE hs.id=? AND hs.user_id=?)
			FROM deliveries d JOIN subscriptions ds ON ds.id=d.subscription_id WHERE ds.id=? AND ds.user_id=?`, sub.ID, owner, sub.ID, owner).Scan(&v.Sent, &v.Pending, &v.Failed, &last, &v.Held)
		v.Stats = fmt.Sprintf("%d sent · %d queued · %d failed", v.Sent, v.Pending, v.Failed)
		if v.Held > 0 {
			v.Stats += fmt.Sprintf(" · %d waiting for CVSS", v.Held)
		}
		v.LastSent = ago(last)
		if sub.Active {
			active++
		}
		failedAll += v.Failed
		views = append(views, v)
	}
	_ = s.Store.DB.QueryRowContext(r.Context(), `SELECT count(*) FROM deliveries d JOIN subscriptions s ON s.id=d.subscription_id WHERE s.user_id=? AND d.status='sent' AND d.sent_at>=?`,
		owner, s.now().AddDate(0, 0, -7).UTC().Format(time.RFC3339)).Scan(&sent7)
	var failures []string
	rows, err := s.Store.DB.QueryContext(r.Context(), `SELECT s.name,e.cve_id,COALESCE(d.last_error,''),d.attempts FROM deliveries d JOIN subscriptions s ON s.id=d.subscription_id JOIN events e ON e.id=d.event_id WHERE s.user_id=? AND d.last_error IS NOT NULL ORDER BY d.id DESC LIMIT 5`, owner)
	if err == nil {
		for rows.Next() {
			var name, cve, msg string
			var attempts int
			if rows.Scan(&name, &cve, &msg, &attempts) == nil {
				failures = append(failures, fmt.Sprintf("%s · %s · attempt %d: %s", name, cve, attempts, msg))
			}
		}
		rows.Close()
	}
	data := map[string]any{"PageTitle": "Alerts", "Subs": views, "Failures": failures, "Flash": flash, "Active": active, "Paused": len(views) - active, "Sent7": sent7, "FailedAll": failedAll}
	if secret != nil {
		data["NewSecret"] = secret
	}
	s.render(w, r, http.StatusOK, "account.html", data)
}

type option struct {
	Value, Label string
	Checked      bool
}

func (s Server) subForm(w http.ResponseWriter, r *http.Request, status int, sub account.Subscription, errMsg string) {
	evs := []option{}
	for _, t := range []string{"new_cve", "high_risk_added", "kev_added", "exploited_in_wild", "poc_published", "exp_published", "epss_jump", "cvss_changed", "patch_available", "malicious_package"} {
		evs = append(evs, option{t, notify.EventLabels[t], contains(sub.Filters.EventTypes, t)})
	}
	channel, frequency := sub.Channel, sub.Frequency
	if channel == "" || !contains(account.Channels, channel) {
		channel = "slack"
	}
	if frequency == "" {
		frequency = "instant"
	}
	chInfo := map[string][2]string{"slack": {"Slack", "Incoming webhook"}, "teams": {"Microsoft Teams", "Workflow webhook"}, "webhook": {"Webhook", "Signed JSON POST"}}
	chs := []choice{}
	for _, c := range account.Channels {
		chs = append(chs, choice{c, chInfo[c][0], chInfo[c][1], channel == c})
	}
	frInfo := map[string][2]string{"instant": {"Instant", "As soon as it happens"}, "daily": {"Daily digest", "08:00 " + tz.Label(time.Now())}, "weekly": {"Weekly digest", "Mondays 08:00 " + tz.Label(time.Now())}}
	frs := []choice{}
	for _, f := range account.Frequencies {
		frs = append(frs, choice{f, frInfo[f][0], frInfo[f][1], frequency == f})
	}
	data := map[string]any{"PageTitle": "Alert", "Sub": sub, "EventTypes": evs, "Channels": chs, "Frequencies": frs, "Error": errMsg, "MaskedTarget": "", "TargetInput": "",
		"CVSSLevels": levels(sub.Filters.MinCVSS, []level{{0, "Any"}, {4, "4.0+"}, {7, "7.0+"}, {9, "9.0+"}}, "%.1f+"),
		"MinEPSS":    percentInput(sub.Filters.MinEPSS)}
	// Known names for the vendor and product suggestions.
	for key, kind := range map[string]string{"VendorNames": "vendor", "ProductNames": "product"} {
		if names, err := s.Store.TopNames(r.Context(), kind, 1500); err == nil {
			data[key] = names
		} else {
			log.Printf("alert form %s names: %v", kind, err)
		}
	}
	if n, err := s.inventory().Count(r.Context(), state(r).session.Owner); err == nil {
		data["InventoryCount"] = n
	}
	if sub.ID != 0 {
		data["MaskedTarget"] = maskURL(sub.Target)
		if h, err := s.subHistory(r.Context(), state(r).session.Owner, sub.ID); err == nil {
			data["History"] = h
		} else {
			log.Printf("alert history: %v", err)
		}
	} else {
		data["TargetInput"] = sub.Target
	}
	s.render(w, r, status, "subscription.html", data)
}

// choice is a radio card: value, title, hint.
type choice struct {
	Value, Label, Hint string
	Checked            bool
}

type level struct {
	Value float64
	Label string
}

type levelOption struct {
	Value, Label string
	Checked      bool
}

// levels turns preset thresholds into radio options; a saved value that is not
// a preset is kept as an extra "custom" option so editing never loses it.
func levels(current float64, presets []level, format string) []levelOption {
	out := []levelOption{}
	found := false
	for _, p := range presets {
		v := ""
		if p.Value != 0 {
			v = strconv.FormatFloat(p.Value, 'f', -1, 64)
		}
		on := p.Value == current
		found = found || on
		out = append(out, levelOption{v, p.Label, on})
	}
	if !found {
		out = append(out, levelOption{strconv.FormatFloat(current, 'f', -1, 64), fmt.Sprintf(format, current), true})
	}
	return out
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// percentInput shows a stored probability (0-1) as the percentage typed in
// the alert form; "" when there is no minimum.
func percentInput(v float64) string {
	if v <= 0 {
		return ""
	}
	return strconv.FormatFloat(v*100, 'g', 6, 64)
}

// parsePercent reads a percentage ("10", "2.5%", "2,5") as a probability.
// Empty means no minimum; anything unreadable is -1, which Validate rejects,
// so a typo never widens the alert to every CVE.
func parsePercent(s string) float64 {
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "%"))
	if s == "" {
		return 0
	}
	v, err := strconv.ParseFloat(strings.Replace(s, ",", ".", 1), 64)
	if err != nil || math.IsNaN(v) {
		return -1
	}
	return v / 100
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" && len(p) <= 100 {
			out = append(out, p)
		}
	}
	return out
}

func (s Server) parseSub(r *http.Request) account.Subscription {
	f := account.Filters{Vendors: splitList(r.PostFormValue("vendors")), Products: splitList(r.PostFormValue("products")), Keywords: splitList(r.PostFormValue("keywords")), Exclude: splitList(r.PostFormValue("exclude")),
		KEVOnly: r.PostFormValue("kev_only") == "1", RequireExploit: r.PostFormValue("require_exploit") == "1"}
	f.MinCVSS, _ = strconv.ParseFloat(r.PostFormValue("min_cvss"), 64)
	f.MinEPSS = parsePercent(r.PostFormValue("min_epss_pct"))
	f.Inventory = r.PostFormValue("inventory") == "1"
	for _, t := range r.PostForm["event_types"] {
		if eventTypes[t] {
			f.EventTypes = append(f.EventTypes, t)
		}
	}
	return account.Subscription{Name: strings.TrimSpace(r.PostFormValue("name")), Filters: f, Channel: r.PostFormValue("channel"), Frequency: r.PostFormValue("frequency"),
		Target: strings.TrimSpace(r.PostFormValue("target")), Active: r.PostFormValue("active") == "1", UserID: state(r).session.Owner}
}

func (s Server) checkTarget(ctx context.Context, sub *account.Subscription) error {
	switch sub.Channel {
	case "slack", "teams", "webhook":
		if sub.Target == "" {
			return errors.New("a webhook URL is required for this channel")
		}
		return netguard.ValidateURL(ctx, sub.Channel, sub.Target)
	default:
		sub.Target = ""
	}
	return nil
}

func (s Server) newSub(w http.ResponseWriter, r *http.Request) {
	sub := account.Subscription{Channel: "slack", Frequency: "instant", Active: true}
	// Prefill from a CVE page or list link (?vendors=wolfssl&products=…&cvss=7);
	// names are checked like vendor page paths and capped, everything else
	// stays default.
	q := r.URL.Query()
	names := func(raw string) []string {
		var out []string
		for _, v := range splitList(raw) {
			if n := search.NormName(v); search.ValidName(n) && len(out) < 10 {
				out = append(out, n)
			}
		}
		return out
	}
	sub.Filters.Vendors, sub.Filters.Products = names(q.Get("vendors")), names(q.Get("products"))
	switch {
	case len(sub.Filters.Products) == 1:
		sub.Name = sub.Filters.Products[0] + " alerts"
	case len(sub.Filters.Products) == 0 && len(sub.Filters.Vendors) == 1:
		sub.Name = sub.Filters.Vendors[0] + " alerts"
	}
	if q.Get("inventory") == "1" {
		sub.Filters.Inventory = true
		if sub.Name == "" {
			sub.Name = "Inventory alerts"
		}
	}
	switch q.Get("cvss") {
	case "4", "7", "9":
		sub.Filters.MinCVSS, _ = strconv.ParseFloat(q.Get("cvss"), 64)
	}
	s.subForm(w, r, http.StatusOK, sub, "")
}

func (s Server) createSub(w http.ResponseWriter, r *http.Request) {
	sub := s.parseSub(r)
	sub.Active = true
	if err := s.checkTarget(r.Context(), &sub); err != nil {
		s.subForm(w, r, http.StatusBadRequest, sub, sentence(err.Error()))
		return
	}
	id, err := s.Accounts.CreateSubscription(r.Context(), sub)
	if err != nil {
		s.subForm(w, r, http.StatusBadRequest, sub, sentence(err.Error()))
		return
	}
	created, _ := s.Accounts.GetSubscription(r.Context(), sub.UserID, id)
	if created.Channel == "webhook" {
		s.renderAccount(w, r, "Subscription created.", map[string]string{"Label": "Webhook signing secret", "Value": created.WebhookSecret})
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (s Server) subID(w http.ResponseWriter, r *http.Request) (account.Subscription, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err == nil {
		sub, err := s.Accounts.GetSubscription(r.Context(), state(r).session.Owner, id)
		if err == nil {
			return sub, true
		}
	}
	s.message(w, r, http.StatusNotFound, "Not Found", "That subscription does not exist.")
	return account.Subscription{}, false
}

func (s Server) editSub(w http.ResponseWriter, r *http.Request) {
	if sub, ok := s.subID(w, r); ok {
		s.subForm(w, r, http.StatusOK, sub, "")
	}
}

func (s Server) updateSub(w http.ResponseWriter, r *http.Request) {
	old, ok := s.subID(w, r)
	if !ok {
		return
	}
	sub := s.parseSub(r)
	sub.ID = old.ID
	if sub.Target == "" && sub.Channel == old.Channel {
		sub.Target = old.Target
	}
	if err := s.checkTarget(r.Context(), &sub); err != nil {
		s.subForm(w, r, http.StatusBadRequest, sub, sentence(err.Error()))
		return
	}
	if err := s.Accounts.UpdateSubscription(r.Context(), sub); err != nil {
		s.subForm(w, r, http.StatusBadRequest, sub, sentence(err.Error()))
		return
	}
	if sub.Channel == "webhook" && old.Channel != "webhook" {
		updated, _ := s.Accounts.GetSubscription(r.Context(), sub.UserID, sub.ID)
		s.renderAccount(w, r, "Subscription saved.", map[string]string{"Label": "Webhook signing secret", "Value": updated.WebhookSecret})
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (s Server) deleteSub(w http.ResponseWriter, r *http.Request) {
	if sub, ok := s.subID(w, r); ok {
		if err := s.Accounts.DeleteSubscription(r.Context(), sub.UserID, sub.ID); err != nil {
			s.message(w, r, 500, "Something Went Wrong", "Please try again later.")
			return
		}
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	}
}

// toggleSub pauses or resumes an alert from the alerts list.
func (s Server) toggleSub(w http.ResponseWriter, r *http.Request) {
	sub, ok := s.subID(w, r)
	if !ok {
		return
	}
	sub.Active = !sub.Active
	if err := s.Accounts.UpdateSubscription(r.Context(), sub); err != nil {
		s.renderAccount(w, r, sentence(err.Error()), nil)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (s Server) testSub(w http.ResponseWriter, r *http.Request) {
	sub, ok := s.subID(w, r)
	if !ok {
		return
	}
	if s.TestLimit != nil {
		if ok, _ := s.TestLimit.Allow(fmt.Sprint("test:", sub.UserID)); !ok {
			s.renderAccount(w, r, "Too many test notifications; try again in a few minutes.", nil)
			return
		}
	}
	if s.Notifier == nil {
		s.renderAccount(w, r, "Notifications are not configured on this server.", nil)
		return
	}
	if err := s.Notifier.SendTest(r.Context(), sub); err != nil {
		s.renderAccount(w, r, "Test failed: "+err.Error(), nil)
		return
	}
	s.renderAccount(w, r, "Test notification sent.", nil)
}

// navSection names the sidebar entry to highlight for a request.
func navSection(r *http.Request) string {
	p := r.URL.Path
	switch {
	case p == "/":
		return "overview"
	case p == "/high-risk":
		return "risk"
	case p == "/cves", strings.HasPrefix(p, "/cve/"), strings.HasPrefix(p, "/vendor/"), strings.HasPrefix(p, "/package/"):
		return "all"
	case strings.HasPrefix(p, "/subscriptions"), p == "/account":
		return "alerts"
	case p == "/account/password":
		return "password"
	}
	seg, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	return seg // trending, news, archive, notifications, admin, about
}

// themeOf is the visitor's colour scheme: dark unless they chose light.
func themeOf(r *http.Request) string {
	if c, err := r.Cookie(themeCookie); err == nil && c.Value == "light" {
		return "light"
	}
	return "dark"
}

// toggleTheme flips the light/dark preference and returns to the page.
func (s Server) toggleTheme(w http.ResponseWriter, r *http.Request) {
	next := "light"
	if themeOf(r) == "light" {
		next = "dark"
	}
	http.SetCookie(w, s.cookie(themeCookie, next, 365*24*time.Hour))
	back := r.PostFormValue("back")
	// Only same-site paths: no scheme, no host, no protocol-relative URL.
	if !strings.HasPrefix(back, "/") || strings.HasPrefix(back, "//") || strings.HasPrefix(back, "/\\") || strings.ContainsAny(back, "\r\n") {
		back = "/"
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// historyRow is one line of an alert's delivery history.
type historyRow struct {
	At, CVEID, Event, Status, Error string
	Attempts                        int
}

var statusLabels = map[string]string{"sent": "Sent", "pending": "Queued", "failed": "Failed", "held": "Waiting for CVSS"}

// subHistory lists an alert's last deliveries and held matches,
// newest first. Every branch is scoped by the owner's user id.
func (s Server) subHistory(ctx context.Context, userID, subID int64) ([]historyRow, error) {
	rows, err := s.Store.DB.QueryContext(ctx, `SELECT * FROM (
		SELECT COALESCE(d.sent_at,d.created_at) AS at,e.cve_id,e.type,d.status,d.attempts,COALESCE(d.last_error,'')
			FROM deliveries d JOIN events e ON e.id=d.event_id JOIN subscriptions s ON s.id=d.subscription_id WHERE s.id=? AND s.user_id=?
		UNION ALL
		SELECT h.created_at,h.cve_id,e.type,'held',0,''
			FROM held_matches h JOIN events e ON e.id=h.event_id JOIN subscriptions s ON s.id=h.subscription_id WHERE s.id=? AND s.user_id=?
	) ORDER BY at DESC LIMIT 50`, subID, userID, subID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []historyRow{}
	for rows.Next() {
		var h historyRow
		var typ, status string
		if err := rows.Scan(&h.At, &h.CVEID, &typ, &status, &h.Attempts, &h.Error); err != nil {
			return nil, err
		}
		h.Event = notify.EventLabels[typ]
		if h.Event == "" {
			h.Event = typ
		}
		h.Status = statusLabels[status]
		if h.Status == "" {
			h.Status = status
		}
		out = append(out, h)
	}
	return out, rows.Err()
}
