package web

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestNotificationsPage(t *testing.T) {
	s, mb := authServer(t)
	alice := signIn(t, s, mb, "alice@example.com")
	if b := alice.do("GET", "/notifications", nil).Body.String(); !strings.Contains(b, "Nothing Sent Yet") {
		t.Fatal("empty state missing")
	}
	for name, ch := range map[string]string{"teams-alert": "teams", "hook-alert": "webhook"} {
		w := alice.do("POST", "/subscriptions", url.Values{"name": {name}, "channel": {ch}, "frequency": {"instant"}, "target": {map[string]string{"teams": "https://x.webhook.office.com/hook", "webhook": "https://example.com/hook"}[ch]}, "csrf": {alice.csrf("/subscriptions/new")}})
		if w.Code >= 400 {
			t.Fatalf("create %s: %d", name, w.Code)
		}
	}
	id := func(name string) (n int64) {
		if err := s.Store.DB.QueryRow(`SELECT id FROM subscriptions WHERE name=?`, name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	teams, hook := id("teams-alert"), id("hook-alert")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.Store.DB.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO cves(id,title,description) VALUES('CVE-2026-1','100% <b>bad</b>','d'),('CVE-2026-2','two','d'),('CVE-2026-3','three','d')`)
	exec(`INSERT INTO events(id,cve_id,type,payload,created_at) VALUES(1,'CVE-2026-1','kev_added','{}','2026-12-18T10:00:00Z'),(2,'CVE-2026-2','new_cve','{}','2026-12-19T10:00:00Z'),(3,'CVE-2026-3','new_cve','{}','2026-12-20T10:00:00Z')`)
	exec(`INSERT INTO deliveries(subscription_id,event_id,status,attempts,sent_at,created_at) VALUES(?,1,'sent',1,'2026-12-18T20:59:30Z','2026-12-18T10:00:00Z')`, teams)
	exec(`INSERT INTO deliveries(subscription_id,event_id,status,attempts,last_error,created_at) VALUES(?,2,'failed',5,'webhook returned HTTP 500','2026-12-19T10:00:00Z')`, hook)
	exec(`INSERT INTO held_matches(subscription_id,event_id,cve_id,created_at) VALUES(?,3,'CVE-2026-3','2026-12-20T10:00:00Z')`, teams)

	// Which CVEs are listed for a query, in page order.
	for query, want := range map[string]string{
		"":                                   "3 2 1",
		"?channel=teams":                     "3 1",
		"?channel=teams&status=sent":         "1",
		"?status=failed":                     "2",
		"?status=held":                       "3",
		"?since=2026-12-19":                  "3 2",
		"?until=2026-12-18":                  "1", // the whole last day counts (sent 23:59:30 in Türkiye)
		"?since=2026-12-19&until=2026-12-19": "2",
		"?q=cve-2026-2":                      "2",
		"?q=100%25":                          "1", // % is literal
		"?q=%25":                             "1",
		"?q=_":                               "",
		fmt.Sprint("?alert=", hook):          "2",
		"?status=bogus&since=x&alert=999":    "3 2 1",
		"?page=9":                            "",
	} {
		w := alice.do("GET", "/notifications"+query, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d", query, w.Code)
		}
		var got []string
		for _, part := range strings.Split(w.Body.String(), `href="/cve/CVE-2026-`)[1:] {
			got = append(got, part[:1])
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("%q lists %q, want %q", query, g, want)
		}
	}
	body := alice.do("GET", "/notifications", nil).Body.String()
	for _, want := range []string{"Microsoft Teams", "teams-alert", "Added to CISA KEV", "webhook returned HTTP 500", "5 attempts", "Waiting for CVSS", "100% &lt;b&gt;bad"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}

	// Other users see the shared alerts' log.
	bob := signIn(t, s, mb, "bob@example.com")
	b := bob.do("GET", fmt.Sprint("/notifications?alert=", teams), nil).Body.String()
	if !strings.Contains(b, "CVE-2026-3") || !strings.Contains(b, "teams-alert") || strings.Contains(b, "Manage alerts") {
		t.Fatal("bob does not see the shared notifications")
	}

	// Paging keeps the filters.
	for i := 10; i < 10+notificationsPerPage; i++ {
		exec(`INSERT INTO events(id,cve_id,type,payload,created_at) VALUES(?,'CVE-2026-1','new_cve','{}','2026-12-17T10:00:00Z')`, i)
		exec(`INSERT INTO deliveries(subscription_id,event_id,status,attempts,created_at) VALUES(?,?,'sent',1,'2026-12-17T10:00:00Z')`, teams, i)
	}
	b = alice.do("GET", "/notifications?channel=teams&status=sent", nil).Body.String()
	if !strings.Contains(b, "page 1 of 2") || !strings.Contains(b, "/notifications?channel=teams&amp;page=2&amp;status=sent") {
		t.Error("next page link must keep the filters")
	}
	if b = alice.do("GET", "/notifications?channel=teams&status=sent&page=2", nil).Body.String(); strings.Count(b, `href="/cve/`) != 1 {
		t.Error("second page should hold the one remaining row")
	}
}
