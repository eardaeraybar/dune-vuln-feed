package web

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"dune/internal/store"
)

func TestAdminPageRequiresAdminAndMarksRisk(t *testing.T) {
	s, mb := authServer(t)
	mb.admins["root"] = true
	if _, err := s.Store.UpsertCVE(t.Context(), store.CVE{ID: "CVE-2026-0001", Title: "x"}); err != nil {
		t.Fatal(err)
	}
	user := signIn(t, s, mb, "user@example.com")
	if w := user.do("GET", "/admin", nil); w.Code != 404 {
		t.Fatalf("non-admin got %d", w.Code)
	}
	if w := user.do("POST", "/admin/risk", url.Values{"cve": {"CVE-2026-0001"}, "reason": {"x"}, "csrf": {user.csrf("/account")}}); w.Code != 404 {
		t.Fatalf("non-admin marked: %d", w.Code)
	}
	admin := signIn(t, s, mb, "root@example.com")
	if w := admin.do("GET", "/admin", nil); w.Code != 200 {
		t.Fatalf("admin got %d", w.Code)
	}
	w := admin.do("POST", "/admin/risk", url.Values{"cve": {"cve-2026-0001"}, "reason": {"<script>x</script>"}, "csrf": {admin.csrf("/admin")}})
	if w.Code != 200 || strings.Contains(w.Body.String(), "<script>x") || !strings.Contains(w.Body.String(), "&lt;script&gt;") {
		t.Fatalf("mark: %d", w.Code)
	}
	if w := admin.do("POST", "/admin/risk", url.Values{"cve": {"CVE-2099-9999"}, "reason": {"x"}, "csrf": {admin.csrf("/admin")}}); w.Code != 400 {
		t.Fatalf("unknown CVE accepted: %d", w.Code)
	}
	if w := admin.do("POST", "/admin/risk/remove", url.Values{"cve": {"CVE-2026-0001"}, "csrf": {admin.csrf("/admin")}}); w.Code != 200 {
		t.Fatalf("unmark: %d", w.Code)
	}
	var n int
	s.Store.DB.QueryRow(`SELECT count(*) FROM manual_risk`).Scan(&n)
	if n != 0 {
		t.Fatal("mark not removed")
	}
}

func TestAdminDeletesUserAfterConfirmation(t *testing.T) {
	s, mb := authServer(t)
	mb.admins["root"], mb.admins["bob"] = true, true
	bob := signIn(t, s, mb, "bob@example.com")
	if w := bob.do("POST", "/subscriptions", url.Values{"name": {"b"}, "channel": {"webhook"}, "target": {"https://example.com/hook"}, "frequency": {"instant"}, "csrf": {bob.csrf("/subscriptions/new")}}); w.Code != 200 {
		t.Fatalf("subscription: %d", w.Code)
	}
	var name, me string
	s.Store.DB.QueryRow(`SELECT username FROM users WHERE username LIKE 'bob%'`).Scan(&name)
	admin := signIn(t, s, mb, "root@example.com")
	s.Store.DB.QueryRow(`SELECT username FROM users WHERE username LIKE 'root%'`).Scan(&me)

	// Step one only asks.
	w := admin.do("POST", "/admin/users/action", url.Values{"username": {name}, "action": {"delete"}, "csrf": {admin.csrf("/admin")}})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Delete "+name+"?") {
		t.Fatalf("confirm step: %d", w.Code)
	}
	var users int
	s.Store.DB.QueryRow(`SELECT count(*) FROM users WHERE username=?`, name).Scan(&users)
	if users != 1 {
		t.Fatal("deleted without confirmation")
	}
	w = admin.do("POST", "/admin/users/action", url.Values{"username": {name}, "action": {"delete-confirm"}, "csrf": {admin.csrf("/admin")}})
	if w.Code != 200 || !strings.Contains(w.Body.String(), name+" deleted.") {
		t.Fatalf("delete: %d", w.Code)
	}
	var subs, sessions int
	s.Store.DB.QueryRow(`SELECT (SELECT count(*) FROM users WHERE username=?),(SELECT count(*) FROM subscriptions),(SELECT count(*) FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.username=?)`, name, name).Scan(&users, &subs, &sessions)
	if users != 0 || subs != 1 || sessions != 0 {
		t.Fatalf("left behind: users=%d subs=%d sessions=%d", users, subs, sessions)
	}
	if !strings.Contains(admin.do("GET", "/account", nil).Body.String(), ">b</a>") {
		t.Fatal("the shared alert did not pass to the remaining admin")
	}
	if bob.do("GET", "/account", nil).Code != 303 {
		t.Fatal("deleted user still signed in")
	}
	// Self-delete is refused; so is deleting the last active admin (CLI path).
	if w = admin.do("POST", "/admin/users/action", url.Values{"username": {me}, "action": {"delete-confirm"}, "csrf": {admin.csrf("/admin")}}); w.Code != 400 {
		t.Fatalf("self delete: %d", w.Code)
	}
	if _, err := s.Accounts.DeleteUser(t.Context(), me); err == nil {
		t.Fatal("last admin deleted")
	}
}

// Retired sources (msrc, now read via csaf) keep old runs but are not listed,
// and a run cut short by a restart does not make a source "Failing".
func TestAdminHidesRetiredSourcesAndRestartCuts(t *testing.T) {
	s, mb := authServer(t)
	mb.admins["root"] = true
	now := time.Now().UTC()
	for _, r := range []struct{ source, status, msg string }{
		{"msrc", "success", ""},
		{"kev", "success", ""},
		{"kev", "error", "context canceled"},
		{"cveorg", "interrupted", "context canceled"},
	} {
		id, err := s.Store.StartRun(t.Context(), r.source, now.Add(-time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Store.FinishRun(t.Context(), id, r.status, r.msg, 0, now); err != nil {
			t.Fatal(err)
		}
	}
	admin := signIn(t, s, mb, "root@example.com")
	w := admin.do("GET", "/admin", nil)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "CISA KEV") {
		t.Fatalf("admin got %d", w.Code)
	}
	if strings.Contains(body, ">msrc<") {
		t.Error("retired msrc source listed")
	}
	if strings.Contains(body, ">Failing<") {
		t.Error("restart-cut run shown as Failing")
	}
}
