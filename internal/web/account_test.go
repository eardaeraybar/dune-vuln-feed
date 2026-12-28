package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"dune/internal/account"
	"dune/internal/db"
	"dune/internal/ratelimit"
	"dune/internal/store"
)

// roster creates test users on demand; names in admins get the admin role.
type roster struct {
	admins map[string]bool
}

const testPassword = "correct horse battery staple"

type browser struct {
	t       *testing.T
	h       http.Handler
	cookies map[string]string
}

func (b *browser) do(method, path string, form url.Values) *httptest.ResponseRecorder {
	b.t.Helper()
	var r *http.Request
	if form != nil {
		r = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	for k, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	w := httptest.NewRecorder()
	b.h.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	return w
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// csrf loads a page and returns the token its forms carry.
func (b *browser) csrf(path string) string {
	b.t.Helper()
	m := csrfRe.FindStringSubmatch(b.do("GET", path, nil).Body.String())
	if m == nil {
		b.t.Fatalf("no csrf token on %s", path)
	}
	return m[1]
}

func authServer(t *testing.T) (Server, *roster) {
	t.Helper()
	d, err := db.Open(t.TempDir() + "/auth.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return Server{Store: store.Store{DB: d}, Accounts: account.Store{DB: d}, BaseURL: "https://vf.example"}, &roster{admins: map[string]bool{}}
}

// login posts the sign-in form.
func login(b *browser, name, pw string) *httptest.ResponseRecorder {
	b.t.Helper()
	return b.do("POST", "/login", url.Values{"username": {name}, "password": {pw}, "csrf": {b.csrf("/login")}})
}

// signIn creates the user (part before "@" of the given address), signs in
// with the one-time password and sets testPassword, as a real user would.
// The first account is an admin unless the roster names the admins.
func signIn(t *testing.T, s Server, rs *roster, email string) *browser {
	t.Helper()
	name, _, _ := strings.Cut(email, "@")
	role := "user"
	var users int
	s.Store.DB.QueryRow(`SELECT count(*) FROM users`).Scan(&users)
	if rs.admins[name] || rs.admins[email] || users == 0 && len(rs.admins) == 0 {
		role = "admin"
	}
	otp, err := s.Accounts.CreateUser(t.Context(), name, role)
	if err != nil {
		t.Fatal(err)
	}
	b := &browser{t: t, h: s.Handler(), cookies: map[string]string{}}
	if w := login(b, name, otp); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/account/password" {
		t.Fatalf("login: %d %q", w.Code, w.Header().Get("Location"))
	}
	w := b.do("POST", "/account/password", url.Values{"current": {otp}, "new": {testPassword}, "confirm": {testPassword}, "csrf": {b.csrf("/account/password")}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("password change: %d %s", w.Code, w.Body)
	}
	return b
}

func TestPostWithoutCSRFIsRejected(t *testing.T) {
	s, mb := authServer(t)
	b := signIn(t, s, mb, "a@example.com")
	w := b.do("POST", "/subscriptions", url.Values{"name": {"x"}, "channel": {"slack"}, "frequency": {"instant"}})
	if w.Code != http.StatusForbidden {
		t.Fatalf("no csrf: %d", w.Code)
	}
	anon := &browser{t: t, h: s.Handler(), cookies: map[string]string{}}
	if w = anon.do("POST", "/login", url.Values{"username": {"a"}, "password": {testPassword}}); w.Code != http.StatusForbidden {
		t.Fatalf("anonymous no csrf: %d", w.Code)
	}
}

func TestUsersCannotChangeSharedAlerts(t *testing.T) {
	s, mb := authServer(t)
	alice := signIn(t, s, mb, "alice@example.com")
	w := alice.do("POST", "/subscriptions", url.Values{"name": {"alice sub"}, "channel": {"webhook"}, "frequency": {"instant"}, "target": {"https://example.com/hook"}, "csrf": {alice.csrf("/subscriptions/new")}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "whsec_") {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var id string
	s.Store.DB.QueryRow(`SELECT id FROM subscriptions`).Scan(&id)
	bob := signIn(t, s, mb, "bob@example.com")
	c := bob.csrf("/account")
	w = bob.do("GET", "/subscriptions/"+id, nil)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "alice sub") || !strings.Contains(body, `<fieldset class="form-lock" disabled>`) || strings.Contains(body, "Save changes") {
		t.Fatalf("bob view: %d", w.Code)
	}
	if strings.Contains(body, "example.com/hook") || strings.Contains(body, "whsec_") {
		t.Fatal("bob sees the webhook URL or secret")
	}
	if w = bob.do("GET", "/subscriptions/new", nil); w.Code != 403 {
		t.Fatalf("bob new form: %d", w.Code)
	}
	for _, p := range []string{"/subscriptions", "/subscriptions/" + id + "/toggle", "/subscriptions/" + id + "/test", "/inventory/import", "/inventory/delete"} {
		if w = bob.do("POST", p, url.Values{"name": {"x"}, "items": {"npm:x"}, "id": {"1"}, "channel": {"webhook"}, "target": {"https://example.com/x"}, "frequency": {"instant"}, "csrf": {c}}); w.Code != 403 {
			t.Errorf("bob POST %s: %d", p, w.Code)
		}
	}
	if w = bob.do("POST", "/subscriptions/"+id, url.Values{"name": {"pwned"}, "channel": {"webhook"}, "target": {"https://example.com/pwned"}, "frequency": {"instant"}, "csrf": {c}}); w.Code != 403 {
		t.Fatalf("bob edit: %d", w.Code)
	}
	if w = bob.do("POST", "/subscriptions/"+id+"/delete", url.Values{"csrf": {c}}); w.Code != 403 {
		t.Fatalf("bob delete: %d", w.Code)
	}
	var name string
	s.Store.DB.QueryRow(`SELECT name FROM subscriptions WHERE id=?`, id).Scan(&name)
	if name != "alice sub" {
		t.Fatalf("subscription changed: %q", name)
	}
	var n, active int
	s.Store.DB.QueryRow(`SELECT count(*),sum(active) FROM subscriptions`).Scan(&n, &active)
	if n != 1 || active != 1 {
		t.Fatalf("%d subscriptions, %d active", n, active)
	}
	body = bob.do("GET", "/account", nil).Body.String()
	if !strings.Contains(body, "alice sub") || !strings.Contains(body, ">View</a>") {
		t.Fatal("bob does not see the shared alert")
	}
	for _, no := range []string{">Edit</a>", "Delete alert", "New alert", "/toggle", "example.com/hook"} {
		if strings.Contains(body, no) {
			t.Errorf("bob's alert list has %q", no)
		}
	}
	if b := bob.do("GET", "/", nil).Body.String(); strings.Contains(b, "/subscriptions/new") {
		t.Error("overview offers bob a new alert")
	}
}

func TestWebhookTargetsAreValidated(t *testing.T) {
	s, mb := authServer(t)
	b := signIn(t, s, mb, "a@example.com")
	for _, tc := range []struct{ channel, target string }{
		{"webhook", "http://127.0.0.1/x"},
		{"webhook", "https://10.0.0.1/x"},
		{"webhook", "https://localhost/x"},
		{"webhook", "http://example.com/x"},
		{"slack", "https://example.com/services/x"},
		{"webhook", ""},
	} {
		w := b.do("POST", "/subscriptions", url.Values{"name": {"h"}, "channel": {tc.channel}, "frequency": {"instant"}, "target": {tc.target}, "csrf": {b.csrf("/subscriptions/new")}})
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s %q accepted: %d", tc.channel, tc.target, w.Code)
		}
	}
	var n int
	s.Store.DB.QueryRow(`SELECT count(*) FROM subscriptions`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d subscriptions stored", n)
	}
	w := b.do("POST", "/subscriptions", url.Values{"name": {"h"}, "channel": {"webhook"}, "frequency": {"instant"}, "target": {"https://example.com/hook"}, "csrf": {b.csrf("/subscriptions/new")}})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "whsec_") {
		t.Fatalf("valid webhook: %d", w.Code)
	}
	if body := b.do("GET", "/account", nil).Body.String(); strings.Contains(body, "/hook") || strings.Contains(body, "whsec_") {
		t.Fatal("account page must mask the URL and hide the secret")
	}
}

func TestAtomFeedsAreGone(t *testing.T) {
	s, mb := authServer(t)
	b := signIn(t, s, mb, "a@example.com")
	w := b.do("POST", "/subscriptions", url.Values{"name": {"feed"}, "channel": {"atom"}, "frequency": {"instant"}, "csrf": {b.csrf("/subscriptions/new")}})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("atom channel accepted: %d", w.Code)
	}
	if strings.Contains(b.do("GET", "/subscriptions/new", nil).Body.String(), `value="atom"`) {
		t.Fatal("form still offers atom")
	}
	for _, p := range []string{"/feed/abc.xml", "/subscriptions/1/feed-token"} {
		if w = b.do("GET", p, nil); w.Code == 200 {
			t.Errorf("%s still served", p)
		}
	}
}

func TestEveryPageRequiresSignIn(t *testing.T) {
	s, _ := authServer(t)
	h := s.Handler()
	for _, p := range []string{"/", "/cve/CVE-2025-1234", "/trending", "/news", "/archive", "/about", "/vendor/acme", "/account", "/admin", "/nope"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != 303 || !strings.HasPrefix(w.Header().Get("Location"), "/login") {
			t.Errorf("%s: %d %q", p, w.Code, w.Header().Get("Location"))
		}
	}
	for _, p := range []string{"/robots.txt", "/sitemap.xml", "/api/v1/cves", "/feeds/kev.atom", "/feed/abc.xml", "/agents.md", "/.well-known/security.txt", "/check"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code == 200 {
			t.Errorf("%s still served", p)
		}
	}
}

func TestPagesAreNotCached(t *testing.T) {
	s, mb := authServer(t)
	b := signIn(t, s, mb, "a@example.com")
	for _, p := range []string{"/", "/account", "/trending"} {
		if got := b.do("GET", p, nil).Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: %q", p, got)
		}
	}
}

func TestPasswordLoginFlow(t *testing.T) {
	s, _ := authServer(t)
	otp, err := s.Accounts.CreateUser(t.Context(), "Alice", "user")
	if err != nil || len(otp) < 16 {
		t.Fatalf("create: %v", err)
	}
	var stored string
	s.Store.DB.QueryRow(`SELECT password_hash FROM users WHERE username='alice'`).Scan(&stored)
	if strings.Contains(stored, otp) || !strings.HasPrefix(stored, "pbkdf2-sha256$600000$") {
		t.Fatalf("password stored as %q", stored)
	}
	b := &browser{t: t, h: s.Handler(), cookies: map[string]string{}}
	if w := login(b, "alice", "wrong password!"); w.Code != 401 || b.cookies[sessionCookie] != "" {
		t.Fatalf("wrong password: %d", w.Code)
	}
	unknown := login(b, "nobody", "wrong password!").Body.String()
	known := login(b, "alice", "wrong password!").Body.String()
	if strings.Contains(unknown, "nobody") != strings.Contains(known, "alice") || !strings.Contains(unknown, "Wrong username or password") {
		t.Fatal("unknown and known users must get the same answer")
	}
	// Sign in with the one-time password: every page leads to the password form.
	w := login(b, "ALICE", otp)
	if w.Code != 303 || w.Header().Get("Location") != "/account/password" {
		t.Fatalf("otp login: %d %q", w.Code, w.Header().Get("Location"))
	}
	var sess *http.Cookie
	for _, ck := range w.Result().Cookies() {
		if ck.Name == sessionCookie {
			sess = ck
		}
	}
	if sess == nil || !sess.HttpOnly || !sess.Secure || sess.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie flags: %+v", sess)
	}
	for _, p := range []string{"/", "/account", "/cve/CVE-2026-1"} {
		if w := b.do("GET", p, nil); w.Code != 303 || w.Header().Get("Location") != "/account/password" {
			t.Errorf("%s before password change: %d", p, w.Code)
		}
	}
	c := b.csrf("/account/password")
	for _, tc := range []struct{ cur, next, confirm, want string }{
		{"bad", testPassword, testPassword, "current password is wrong"},
		{otp, "short", "short", "at least 15"},
		{otp, "alice-alice-2026!", "alice-alice-2026!", "only the username"},
		{otp, testPassword, testPassword + "x", "do not match"},
		{otp, otp, otp, "different from the current"},
	} {
		w := b.do("POST", "/account/password", url.Values{"current": {tc.cur}, "new": {tc.next}, "confirm": {tc.confirm}, "csrf": {c}})
		if w.Code != 400 || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%q: %d", tc.want, w.Code)
		}
	}
	// Another session of the same user is signed out by the change.
	other := &browser{t: t, h: s.Handler(), cookies: map[string]string{}}
	login(other, "alice", otp)
	if w := b.do("POST", "/account/password", url.Values{"current": {otp}, "new": {testPassword}, "confirm": {testPassword}, "csrf": {c}}); w.Code != 303 {
		t.Fatalf("change: %d %s", w.Code, w.Body)
	}
	if w := b.do("GET", "/", nil); w.Code != 200 {
		t.Fatalf("after change: %d", w.Code)
	}
	if w := other.do("GET", "/", nil); w.Code != 303 || w.Header().Get("Location") != "/login" {
		t.Fatalf("other session survived: %d", w.Code)
	}
	if w := login(other, "alice", otp); w.Code != 401 {
		t.Fatal("one-time password still works")
	}
	// Logout ends the session server-side.
	tok := b.cookies[sessionCookie]
	b.do("POST", "/logout", url.Values{"csrf": {b.csrf("/account")}})
	if _, err := s.Accounts.GetSession(t.Context(), tok); err == nil {
		t.Fatal("session survives logout")
	}
}

func TestAccountLocksAfterRepeatedFailures(t *testing.T) {
	s, rs := authServer(t)
	now := time.Now()
	s.Accounts.Now = func() time.Time { return now }
	signIn(t, s, rs, "bob@example.com")
	b := &browser{t: t, h: s.Handler(), cookies: map[string]string{}}
	for i := 0; i < 10; i++ {
		login(b, "bob", "not the password")
	}
	if w := login(b, "bob", testPassword); w.Code != 429 {
		t.Fatalf("locked account accepted the right password: %d", w.Code)
	}
	now = now.Add(16 * time.Minute)
	if w := login(b, "bob", testPassword); w.Code != 303 {
		t.Fatalf("lock did not expire: %d", w.Code)
	}
}

func TestLoginRateLimitPerIP(t *testing.T) {
	s, _ := authServer(t)
	s.LoginLimit = ratelimit.Every(3, 15*time.Minute)
	b := &browser{t: t, h: s.Handler(), cookies: map[string]string{}}
	var last int
	for i := 0; i < 4; i++ {
		last = login(b, "x", "y").Code
	}
	if last != 429 {
		t.Fatalf("4th attempt: %d", last)
	}
}

// An address over its own limit must not lock everyone else out.
func TestLoginLimitedIPLeavesOthersAlone(t *testing.T) {
	s, _ := authServer(t)
	s.LoginLimit = ratelimit.Every(3, 15*time.Minute)
	s.LoginTotal = ratelimit.Every(5, 15*time.Minute)
	for i := 0; i < 50; i++ {
		if got := s.allowLogin("198.51.100.1"); got != (i < 3) {
			t.Fatalf("attempt %d from one address: %v", i+1, got)
		}
	}
	if !s.allowLogin("198.51.100.2") || !s.allowLogin("198.51.100.3") {
		t.Fatal("another address was locked out")
	}
	if s.allowLogin("198.51.100.4") {
		t.Fatal("site-wide limit not applied")
	}
}

// The second copy of a sign-in form lands on the overview, not on an error.
func TestLoginFormSentTwice(t *testing.T) {
	s, rs := authServer(t)
	signIn(t, s, rs, "dave@example.com")
	b := &browser{t: t, h: s.Handler(), cookies: map[string]string{}}
	form := url.Values{"username": {"dave"}, "password": {testPassword}, "csrf": {b.csrf("/login")}}
	for i := 1; i <= 2; i++ {
		if w := b.do("POST", "/login", form); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
			t.Fatalf("submit %d: %d %q", i, w.Code, w.Header().Get("Location"))
		}
	}
	if w := b.do("POST", "/theme", form); w.Code != http.StatusForbidden {
		t.Fatalf("stale token accepted elsewhere: %d", w.Code)
	}
	anon := &browser{t: t, h: s.Handler(), cookies: map[string]string{}}
	if w := anon.do("POST", "/login", form); w.Code != http.StatusForbidden {
		t.Fatalf("anonymous sign-in without its cookie: %d", w.Code)
	}
}

func TestDisabledUserIsSignedOut(t *testing.T) {
	s, rs := authServer(t)
	b := signIn(t, s, rs, "carol@example.com")
	if err := s.Accounts.SetDisabled(t.Context(), "carol", true); err != nil {
		t.Fatal(err)
	}
	if w := b.do("GET", "/", nil); w.Code != 303 {
		t.Fatalf("disabled user still signed in: %d", w.Code)
	}
	if w := login(b, "carol", testPassword); w.Code != 401 {
		t.Fatalf("disabled user signed in: %d", w.Code)
	}
}

func TestAdminManagesUsers(t *testing.T) {
	s, rs := authServer(t)
	rs.admins["root"] = true
	admin := signIn(t, s, rs, "root")
	user := signIn(t, s, rs, "dave")
	if w := user.do("POST", "/admin/users", url.Values{"username": {"eve"}, "csrf": {user.csrf("/account")}}); w.Code != 404 {
		t.Fatalf("non-admin created a user: %d", w.Code)
	}
	w := admin.do("POST", "/admin/users", url.Values{"username": {"Erin.Smith"}, "csrf": {admin.csrf("/admin")}})
	otp := regexp.MustCompile(`<code class="otp">([A-Za-z0-9_-]{20})</code>`).FindStringSubmatch(w.Body.String())
	if w.Code != 200 || otp == nil || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("create: %d", w.Code)
	}
	if strings.Contains(admin.do("GET", "/admin", nil).Body.String(), otp[1]) {
		t.Fatal("one-time password shown again")
	}
	if w := login(&browser{t: t, h: s.Handler(), cookies: map[string]string{}}, "erin.smith", otp[1]); w.Code != 303 {
		t.Fatalf("new user cannot sign in: %d", w.Code)
	}
	for _, bad := range []string{"<x>", "-a", "dave"} {
		if w := admin.do("POST", "/admin/users", url.Values{"username": {bad}, "csrf": {admin.csrf("/admin")}}); w.Code != 400 {
			t.Errorf("username %q accepted: %d", bad, w.Code)
		}
	}
	act := func(name, action string) int {
		return admin.do("POST", "/admin/users/action", url.Values{"username": {name}, "action": {action}, "csrf": {admin.csrf("/admin")}}).Code
	}
	if act("root", "disable") != 400 || act("root", "make-user") != 400 {
		t.Fatal("admin could lock themselves out")
	}
	if act("dave", "disable") != 200 || user.do("GET", "/", nil).Code != 303 {
		t.Fatal("disable did not sign dave out")
	}
	if act("dave", "enable") != 200 || act("dave", "make-admin") != 200 || act("dave", "make-user") != 200 {
		t.Fatal("enable / role change")
	}
	if act("ghost", "reset") != 400 {
		t.Fatal("reset of unknown user")
	}
	w = admin.do("POST", "/admin/users/action", url.Values{"username": {"dave"}, "action": {"reset"}, "csrf": {admin.csrf("/admin")}})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `class="otp"`) {
		t.Fatalf("reset: %d", w.Code)
	}
	if login(&browser{t: t, h: s.Handler(), cookies: map[string]string{}}, "dave", testPassword).Code != 401 {
		t.Fatal("old password works after reset")
	}
}

func TestThemeToggleStaysOnSite(t *testing.T) {
	s, rs := authServer(t)
	b := signIn(t, s, rs, "tina@example.com")
	if body := b.do("GET", "/trending", nil).Body.String(); !strings.Contains(body, `<html lang="en" class="dark">`) {
		t.Fatal("dark is the default")
	}
	w := b.do("POST", "/theme", url.Values{"back": {"/trending?window=30"}, "csrf": {b.csrf("/account")}})
	if w.Code != 303 || w.Header().Get("Location") != "/trending?window=30" {
		t.Fatalf("toggle: %d %q", w.Code, w.Header().Get("Location"))
	}
	if body := b.do("GET", "/trending", nil).Body.String(); strings.Contains(body, `class="dark"`) {
		t.Fatal("light not applied")
	}
	for _, evil := range []string{"https://evil.example/", "//evil.example/", "/\\evil.example", "javascript:alert(1)"} {
		if w := b.do("POST", "/theme", url.Values{"back": {evil}, "csrf": {b.csrf("/account")}}); w.Header().Get("Location") != "/" {
			t.Errorf("open redirect via %q: %q", evil, w.Header().Get("Location"))
		}
	}
}

func TestNewAlertPrefillsVendorFromQuery(t *testing.T) {
	s, mb := authServer(t)
	b := signIn(t, s, mb, "a@example.com")
	body := b.do("GET", "/subscriptions/new?vendors=WolfSSL", nil).Body.String()
	if !strings.Contains(body, `value="wolfssl"`) || !strings.Contains(body, `value="wolfssl alerts"`) {
		t.Fatal("vendor not prefilled")
	}
	body = b.do("GET", "/subscriptions/new?vendors=f5&products=nginx_plus&cvss=7", nil).Body.String()
	if !strings.Contains(body, `value="nginx_plus"`) || !strings.Contains(body, `value="nginx_plus alerts"`) || !strings.Contains(body, `value="f5"`) {
		t.Fatal("product prefill")
	}
	body = b.do("GET", "/subscriptions/new?vendors=%3Cscript%3E", nil).Body.String()
	if strings.Contains(body, "&lt;script&gt;") || strings.Contains(body, "<script>") {
		t.Fatal("invalid vendor name must be dropped")
	}
	w := b.do("POST", "/subscriptions", url.Values{"name": {"h"}, "channel": {"webhook"}, "frequency": {"instant"}, "target": {"https://example.com/hook"}, "csrf": {b.csrf("/subscriptions/new")}})
	if w.Code != http.StatusSeeOther && w.Code != http.StatusOK {
		t.Fatalf("create: %d", w.Code)
	}
	if !strings.Contains(b.do("GET", "/account", nil).Body.String(), `>Edit</a>`) {
		t.Fatal("alert list has no Edit action")
	}
}

func TestAlertDeliveryHistory(t *testing.T) {
	s, mb := authServer(t)
	alice := signIn(t, s, mb, "alice@example.com")
	w := alice.do("POST", "/subscriptions", url.Values{"name": {"hist"}, "channel": {"webhook"}, "frequency": {"daily"}, "target": {"https://example.com/hook"}, "csrf": {alice.csrf("/subscriptions/new")}})
	if w.Code != http.StatusOK {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var id, aliceID int64
	var freq string
	s.Store.DB.QueryRow(`SELECT id,user_id,frequency FROM subscriptions`).Scan(&id, &aliceID, &freq)
	if freq != "daily" {
		t.Fatalf("frequency = %q", freq)
	}
	for _, q := range []string{
		`INSERT INTO cves(id,title,description) VALUES('CVE-2026-1','a','d'),('CVE-2026-2','b','d')`,
		`INSERT INTO events(id,cve_id,type,payload,created_at) VALUES(1,'CVE-2026-1','kev_added','{}','2026-12-19T10:00:00Z'),(2,'CVE-2026-2','new_cve','{}','2026-12-19T11:00:00Z')`,
		`INSERT INTO deliveries(subscription_id,event_id,status,attempts,last_error,created_at) VALUES(?,1,'failed',5,'webhook returned HTTP 500 <b>x</b>','2026-12-19T10:00:00Z')`,
		`INSERT INTO held_matches(subscription_id,event_id,cve_id,created_at) VALUES(?,2,'CVE-2026-2','2026-12-19T11:00:00Z')`,
	} {
		args := []any{}
		if strings.Contains(q, "?") {
			args = append(args, id)
		}
		if _, err := s.Store.DB.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	body := alice.do("GET", fmt.Sprint("/subscriptions/", id), nil).Body.String()
	for _, want := range []string{"Delivery History", "CVE-2026-1", "Failed", "Waiting for CVSS", "&lt;b&gt;x&lt;/b&gt;", `value="daily" checked`} {
		if !strings.Contains(body, want) {
			t.Errorf("history page lacks %q", want)
		}
	}
	if strings.Index(body, "CVE-2026-2</a>") > strings.Index(body, "CVE-2026-1</a>") {
		t.Error("history must be newest first")
	}
	bob := signIn(t, s, mb, "bob@example.com")
	var bobID int64
	s.Store.DB.QueryRow(`SELECT id FROM users WHERE username='bob'`).Scan(&bobID)
	if h, err := s.subHistory(t.Context(), bobID, id); err != nil || len(h) != 0 {
		t.Fatalf("history must be scoped by user: %d rows, %v", len(h), err)
	}
	if h, _ := s.subHistory(t.Context(), aliceID, id); len(h) != 2 {
		t.Fatalf("alice history rows = %d", len(h))
	}
	if w := bob.do("GET", fmt.Sprint("/subscriptions/", id), nil); w.Code != 200 || !strings.Contains(w.Body.String(), "CVE-2026-1</a>") {
		t.Fatalf("bob cannot see the shared history: %d", w.Code)
	}
}

func TestAboutIsForAdmins(t *testing.T) {
	s, mb := authServer(t)
	if _, err := s.Store.DB.Exec(`INSERT INTO cves(id,title,description) VALUES('CVE-2025-1234','t','d')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.DB.Exec(`INSERT INTO scores(cve_id,score,updated_at) VALUES('CVE-2025-1234',50,'2025-01-01')`); err != nil {
		t.Fatal(err)
	}
	admin := signIn(t, s, mb, "alice@example.com")
	analyst := signIn(t, s, mb, "bob@example.com")
	if a, b := admin.do("GET", "/about", nil).Code, analyst.do("GET", "/about", nil).Code; a != 200 || b != 404 {
		t.Fatalf("/about: admin %d, analyst %d", a, b)
	}
	for _, p := range []string{"/", "/cve/CVE-2025-1234"} {
		a, b := admin.do("GET", p, nil), analyst.do("GET", p, nil)
		if a.Code != 200 || b.Code != 200 {
			t.Fatalf("%s: admin %d, analyst %d", p, a.Code, b.Code)
		}
		if strings.Count(a.Body.String(), `href="/about`) != 2 || strings.Contains(b.Body.String(), `href="/about`) {
			t.Fatalf("%s: About links are wrong", p)
		}
	}
}

// A password from before the current rules still signs in, but only to be
// replaced; one that meets them is never asked to change.
func TestWeakPasswordMustBeReplacedAtSignIn(t *testing.T) {
	s, mb := authServer(t)
	signIn(t, s, mb, "alice@example.com")
	fresh := func() *browser { return &browser{t: t, h: s.Handler(), cookies: map[string]string{}} }
	if w := login(fresh(), "alice", testPassword); w.Header().Get("Location") != "/" {
		t.Fatalf("good password: %q", w.Header().Get("Location"))
	}
	h, err := account.HashPassword("twelve chars")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Store.DB.Exec(`UPDATE users SET password_hash=?`, h); err != nil {
		t.Fatal(err)
	}
	b := fresh()
	if w := login(b, "alice", "twelve chars"); w.Header().Get("Location") != "/account/password?why=rules" {
		t.Fatalf("weak password: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := b.do("GET", "/", nil); w.Header().Get("Location") != "/account/password" {
		t.Fatalf("other pages must wait: %d", w.Code)
	}
	if w := b.do("GET", "/account/password?why=rules", nil); !strings.Contains(w.Body.String(), "no longer meets") {
		t.Fatal("the reason is missing")
	}
	w := b.do("POST", "/account/password", url.Values{"current": {"twelve chars"}, "new": {testPassword}, "confirm": {testPassword}, "csrf": {b.csrf("/account/password")}})
	if w.Code != http.StatusSeeOther || b.do("GET", "/", nil).Code != http.StatusOK {
		t.Fatalf("change: %d %s", w.Code, w.Body)
	}
}
