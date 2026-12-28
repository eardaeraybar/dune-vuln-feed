package notify

import (
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"dune/internal/account"
	"dune/internal/db"
	"dune/internal/inventory"
	"dune/internal/source/sourcetest"
)

func f64(v float64) *float64 { return &v }

func TestMatch(t *testing.T) {
	c := Facts{CVEID: "CVE-1", Title: "Remote code execution in Foo", Vendors: []string{"acme"}, Products: []string{"foo"}, CVSS: f64(9.8), EPSS: 0.4, KEV: true}
	cases := []struct {
		f    account.Filters
		typ  string
		want bool
	}{
		{account.Filters{}, "kev_added", true},
		{account.Filters{EventTypes: []string{"poc_published"}}, "kev_added", false},
		{account.Filters{Vendors: []string{"ACME", "other"}}, "kev_added", true},
		{account.Filters{Vendors: []string{"other"}}, "kev_added", false},
		{account.Filters{Products: []string{"foo"}, Keywords: []string{"code execution"}}, "x", true},
		{account.Filters{Keywords: []string{"sql injection"}}, "x", false},
		{account.Filters{MinCVSS: 9}, "x", true},
		{account.Filters{MinCVSS: 9.9}, "x", false},
		{account.Filters{MinEPSS: 0.5}, "x", false},
		{account.Filters{KEVOnly: true}, "x", true},
		{account.Filters{RequireExploit: true}, "x", false},
		{account.Filters{}, "new_cve", false},
		{account.Filters{Vendors: []string{"acme"}}, "new_cve", false},
		{account.Filters{Vendors: []string{"acme"}, EventTypes: []string{"new_cve"}}, "new_cve", true},
		{account.Filters{EventTypes: []string{"kev_added"}}, "new_cve", false},
	}
	for i, tc := range cases {
		if got := Match(tc.f, tc.typ, c, nil); got != tc.want {
			t.Errorf("case %d: got %v want %v", i, got, tc.want)
		}
	}
	cna := Facts{CVEID: "CVE-2", Vendors: []string{"palo_alto_networks"}, Products: []string{"pan-os"}}
	if !Match(account.Filters{Vendors: []string{"paloaltonetworks"}, Products: []string{"PAN-OS"}}, "x", cna, nil) {
		t.Error("CPE slug must match the CNA's spelling of the same vendor")
	}
	if Match(account.Filters{Vendors: []string{"sap"}}, "x", Facts{Vendors: []string{"whatsapp"}}, nil) {
		t.Error("vendor match must not be a substring match")
	}
	if Match(account.Filters{MinCVSS: 1}, "x", Facts{}, nil) {
		t.Error("missing CVSS must not pass a CVSS floor")
	}
}

func TestMatchExclude(t *testing.T) {
	f := account.Filters{Vendors: []string{"linux"}, MinCVSS: 7, EventTypes: []string{"new_cve"}, Exclude: []string{"HID:"}}
	for title, want := range map[string]bool{
		"HID: magicmouse: Prevent out-of-bounds (OOB) read":           false,
		"Linux kernel: HID: wacom: stop hardware":                     false,
		"platform/x86: intel-hid: HID: again":                         false,
		"Linux kernel: platform/x86: intel-hid: Protect ACPI handler": true,
		"Bluetooth: HIDP: fix":                                        true,
		"net: fix use after free":                                     true,
	} {
		c := Facts{Title: title, Description: "mentions HID: only here", Vendors: []string{"linux"}, CVSS: f64(8)}
		if got := Match(f, "new_cve", c, nil); got != want {
			t.Errorf("%q: got %v want %v", title, got, want)
		}
		// An excluded CVE is not held for its score either.
		c.CVSS = nil
		if got := waitsForCVSS(f, "new_cve", c, nil); got != want {
			t.Errorf("%q held: got %v want %v", title, got, want)
		}
	}
	if hasTerm("hidden field", "hid") || !hasTerm("a HID device", "hid") || hasTerm("x", " ") {
		t.Error("terms must match whole words")
	}
}

func TestNextSend(t *testing.T) {
	// 2026-12-19 is a Saturday. 10:00 Istanbul = 07:00 UTC.
	now := time.Date(2026, 12, 19, 7, 0, 0, 0, time.UTC)
	if got := account.NextSend("instant", now); !got.Equal(now) {
		t.Errorf("instant: %v", got)
	}
	if got := account.NextSend("daily", now); !got.Equal(time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)) {
		t.Errorf("daily: %v", got)
	}
	if got := account.NextSend("weekly", now); !got.Equal(time.Date(2026, 12, 21, 5, 0, 0, 0, time.UTC)) {
		t.Errorf("weekly: %v", got)
	}
	early := time.Date(2026, 12, 21, 4, 0, 0, 0, time.UTC) // Monday 07:00 local
	if got := account.NextSend("weekly", early); !got.Equal(time.Date(2026, 12, 21, 5, 0, 0, 0, time.UTC)) {
		t.Errorf("weekly same day: %v", got)
	}
}

type fixture struct {
	n     Notifier
	acc   account.Store
	user  account.User
	now   time.Time
	slack string // capture endpoint for Slack posts
	posts []string
	mu    sync.Mutex
	hooks map[string]http.HandlerFunc // other webhook hosts, served in memory
}

func (f *fixture) texts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.posts...)
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	d, err := db.Open(t.TempDir() + "/n.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	f := &fixture{now: time.Date(2026, 12, 19, 7, 0, 0, 0, time.UTC)}
	clock := func() time.Time { return f.now }
	f.acc = account.Store{DB: d, Now: clock}
	// Webhooks are served in memory (no sockets): Slack posts are captured,
	// other hosts go to f.hooks.
	f.slack = "https://hooks.slack.com/services/test"
	f.hooks = map[string]http.HandlerFunc{}
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.String() == f.slack {
			var m struct{ Text string }
			json.NewDecoder(r.Body).Decode(&m)
			f.mu.Lock()
			f.posts = append(f.posts, m.Text)
			f.mu.Unlock()
			return
		}
		if h, ok := f.hooks[r.URL.Host]; ok {
			h(w, r)
			return
		}
		http.NotFound(w, r)
	})
	f.n = Notifier{DB: d, Accounts: f.acc, HTTP: sourcetest.Client(sourcetest.Handler{Handler: mux}), BaseURL: "https://vf.example", Now: clock}
	if _, err = f.acc.CreateUser(t.Context(), "alice", "user"); err != nil {
		t.Fatal(err)
	}
	f.user = account.User{Username: "alice", Role: "user"}
	if err = d.QueryRow(`SELECT id FROM users WHERE username='alice'`).Scan(&f.user.ID); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO cves(id,title,description,vendors,products,cvss_score) VALUES('CVE-2026-1','Foo <RCE>','desc','["acme"]','["foo"]',9.8)`,
		`INSERT INTO cves(id,title,description,vendors,products,cvss_score) VALUES('CVE-2026-2','Bar bug','desc','["other"]','["bar"]',5.0)`,
		`INSERT INTO kev(cve_id,date_added) VALUES('CVE-2026-1','2026-12-19')`,
	} {
		if _, err = d.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *fixture) event(t *testing.T, cve, typ string) {
	t.Helper()
	f.now = f.now.Add(time.Second)
	if _, err := f.n.DB.Exec(`INSERT INTO events(cve_id,type,payload,created_at) VALUES(?,?,'{}',?)`, cve, typ, ts(f.now)); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) sub(t *testing.T, s account.Subscription) int64 {
	t.Helper()
	s.UserID = f.user.ID
	if s.Channel == "slack" {
		s.Target = f.slack
	}
	id, err := f.acc.CreateSubscription(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestMatchNewIsIdempotentAndFiltered(t *testing.T) {
	f := newFixture(t)
	f.sub(t, account.Subscription{Name: "acme", Channel: "slack", Frequency: "instant", Filters: account.Filters{Vendors: []string{"acme"}}})
	f.event(t, "CVE-2026-1", "kev_added")
	f.event(t, "CVE-2026-2", "kev_added")
	n, err := f.n.MatchNew(t.Context())
	if err != nil || n != 1 {
		t.Fatalf("first match: %d %v", n, err)
	}
	if n, err = f.n.MatchNew(t.Context()); err != nil || n != 0 {
		t.Fatalf("second match: %d %v", n, err)
	}
	sent, err := f.n.SendDue(t.Context())
	if posts := f.texts(); err != nil || sent != 1 || len(posts) != 1 || !strings.Contains(posts[0], "<https://vf.example/cve/CVE-2026-1|CVE-2026-1>") {
		t.Fatalf("send: %d %v posts=%q", sent, err, posts)
	}
	if sent, _ = f.n.SendDue(t.Context()); sent != 0 {
		t.Fatal("delivery sent twice")
	}
}

func TestMatchNewUsesCNAVendors(t *testing.T) {
	f := newFixture(t)
	if _, err := f.n.DB.Exec(`INSERT INTO cves(id,title,description,cna_vendors,cna_products) VALUES('CVE-2026-3','PAN-OS bug','desc','["palo_alto_networks"]','["pan-os"]')`); err != nil {
		t.Fatal(err)
	}
	f.sub(t, account.Subscription{Name: "edge", Channel: "slack", Frequency: "instant", Filters: account.Filters{Vendors: []string{"paloaltonetworks"}}})
	f.event(t, "CVE-2026-3", "kev_added")
	f.event(t, "CVE-2026-2", "kev_added")
	if n, err := f.n.MatchNew(t.Context()); err != nil || n != 1 {
		t.Fatalf("match: %d %v", n, err)
	}
}

func TestBareVendor(t *testing.T) {
	for in, want := range map[string]string{
		"tenable,_inc.": "tenable", "Tenable, Inc.": "tenable", "microsoft_corporation": "microsoft", "sap_se": "sap",
		"acme_co.,_ltd.": "acme", "paloaltonetworks": "paloaltonetworks", "cisco": "cisco", "inc": "inc", "the_apache_software_foundation": "the_apache_software_foundation",
	} {
		if got := BareVendor(in); got != want {
			t.Errorf("BareVendor(%q) = %q, want %q", in, got, want)
		}
	}
}

// A new CVE often has only the CNA's vendor name, like "tenable,_inc.".
func TestMatchNewCVEByBareCNAVendor(t *testing.T) {
	f := newFixture(t)
	if _, err := f.n.DB.Exec(`INSERT INTO cves(id,title,description,cna_vendors,cna_products) VALUES('CVE-2026-4','Nessus bug','desc','["tenable,_inc."]','["nessus"]')`); err != nil {
		t.Fatal(err)
	}
	f.sub(t, account.Subscription{Name: "tenable", Channel: "slack", Frequency: "instant", Filters: account.Filters{Vendors: []string{"tenable"}, EventTypes: []string{"new_cve"}}})
	f.sub(t, account.Subscription{Name: "all", Channel: "slack", Frequency: "instant", Filters: account.Filters{Vendors: []string{"tenable"}}})
	f.event(t, "CVE-2026-4", "new_cve")
	if n, err := f.n.MatchNew(t.Context()); err != nil || n != 1 {
		t.Fatalf("match: %d %v (want only the opted-in alert)", n, err)
	}
}

func TestEventsBeforeSubscriptionAreIgnored(t *testing.T) {
	f := newFixture(t)
	f.event(t, "CVE-2026-1", "kev_added")
	f.now = f.now.Add(time.Minute)
	f.sub(t, account.Subscription{Name: "all", Channel: "slack", Frequency: "instant"})
	if n, _ := f.n.MatchNew(t.Context()); n != 0 {
		t.Fatalf("old event delivered: %d", n)
	}
}

func TestDailyDigestWaitsAndGroupsByCVE(t *testing.T) {
	f := newFixture(t)
	f.sub(t, account.Subscription{Name: "daily", Channel: "slack", Frequency: "daily"})
	f.event(t, "CVE-2026-1", "kev_added")
	f.event(t, "CVE-2026-1", "high_risk_added")
	f.event(t, "CVE-2026-2", "poc_published")
	if _, err := f.n.MatchNew(t.Context()); err != nil {
		t.Fatal(err)
	}
	if sent, _ := f.n.SendDue(t.Context()); sent != 0 {
		t.Fatal("digest sent before 08:00")
	}
	f.now = time.Date(2026, 12, 20, 5, 0, 1, 0, time.UTC)
	sent, err := f.n.SendDue(t.Context())
	posts := f.texts()
	if err != nil || sent != 3 || len(posts) != 1 {
		t.Fatalf("digest: sent=%d err=%v posts=%d", sent, err, len(posts))
	}
	text := posts[0]
	if strings.Count(text, "|CVE-2026-1>") != 1 || !strings.Contains(text, "Added to CISA KEV, Now high risk") {
		t.Fatalf("events of one CVE should share a line:\n%s", text)
	}
}

func TestWebhookSignedAndRetriedThenFailed(t *testing.T) {
	f := newFixture(t)
	var mu sync.Mutex
	var bodies [][]byte
	var headers []http.Header
	status := http.StatusInternalServerError
	f.hooks["hook.example"] = func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies, headers = append(bodies, b), append(headers, r.Header.Clone())
		mu.Unlock()
		w.WriteHeader(status)
	}
	id := f.sub(t, account.Subscription{Name: "hook", Channel: "webhook", Frequency: "instant", Target: "https://hook.example/h"})
	sub, _ := f.acc.GetSubscription(t.Context(), f.user.ID, id)
	f.event(t, "CVE-2026-1", "kev_added")
	f.n.MatchNew(t.Context())
	for i := 0; i < MaxAttempts; i++ {
		f.n.SendDue(t.Context())
		f.now = f.now.Add(time.Hour)
	}
	var st string
	var attempts int
	f.n.DB.QueryRow(`SELECT status,attempts FROM deliveries`).Scan(&st, &attempts)
	if st != "failed" || attempts != MaxAttempts || len(bodies) != MaxAttempts {
		t.Fatalf("status=%s attempts=%d posts=%d", st, attempts, len(bodies))
	}
	h := headers[0]
	if !Verify(sub.WebhookSecret, h.Get("X-Dune-Timestamp"), h.Get("X-Dune-Signature"), bodies[0], time.Unix(mustInt(h.Get("X-Dune-Timestamp")), 0), time.Minute) {
		t.Fatal("signature does not verify")
	}
	if Verify(sub.WebhookSecret, h.Get("X-Dune-Timestamp"), h.Get("X-Dune-Signature"), append(bodies[0], ' '), time.Unix(mustInt(h.Get("X-Dune-Timestamp")), 0), time.Minute) {
		t.Fatal("tampered body verified")
	}
	var payload struct {
		Events []Item `json:"events"`
	}
	if err := json.Unmarshal(bodies[0], &payload); err != nil || len(payload.Events) != 1 || payload.Events[0].CVEID != "CVE-2026-1" || !payload.Events[0].KEV {
		t.Fatalf("payload: %s", bodies[0])
	}
}

func mustInt(s string) int64 {
	var n int64
	json.Unmarshal([]byte(s), &n)
	return n
}

func TestSlackTextEscapesControlCharacters(t *testing.T) {
	text := slackText(account.Subscription{Name: "<!channel>"}, []line{{CVEID: "CVE-1", Title: "<https://evil|click> & co", URL: "https://vf.example/cve/CVE-1", Labels: []string{"KEV"}}})
	if strings.Contains(text, "<!channel>") || strings.Contains(text, "<https://evil") || !strings.Contains(text, "&amp; co") {
		t.Fatalf("unescaped: %s", text)
	}
}

func TestTeamsCardEscapesMarkdown(t *testing.T) {
	card := teamsCard(account.Subscription{Name: "x"}, []line{{CVEID: "CVE-1", URL: "https://vf.example/cve/CVE-1", Title: "[click](https://evil.example)", Labels: []string{"KEV"}}})
	b, _ := json.Marshal(card)
	if strings.Contains(string(b), "[click](https://evil") {
		t.Fatalf("markdown link survived: %s", b)
	}
}

func TestUnverifiedPoCLabel(t *testing.T) {
	lines := group([]Item{
		{CVEID: "CVE-1", Type: "poc_published", Data: json.RawMessage(`{"confidence":"unverified"}`)},
		{CVEID: "CVE-2", Type: "poc_published", Data: json.RawMessage(`{"confidence":"verified"}`)},
		{CVEID: "CVE-3", Type: "poc_published"},
	})
	want := []string{"Public PoC published (unverified, GitHub)", "Public PoC published", "Public PoC published"}
	for i, l := range lines {
		if len(l.Labels) != 1 || l.Labels[0] != want[i] {
			t.Errorf("%s labels %v, want %q", l.CVEID, l.Labels, want[i])
		}
	}
}

func TestMatchNewUsesAffectedPackages(t *testing.T) {
	f := newFixture(t)
	for _, q := range []string{
		`INSERT INTO cves(id,title,description) VALUES('CVE-2026-4','Archive bug','desc')`,
		`INSERT INTO affected(cve_id,source,ecosystem,package,introduced,fixed) VALUES('CVE-2026-4','osv','NuGet','SharpCompress','0','0.40.0')`,
		`INSERT INTO cves(id,title,description) VALUES('CVE-2026-5','GNU tar bug','desc')`,
		`INSERT INTO affected(cve_id,source,ecosystem,package,introduced,fixed) VALUES('CVE-2026-5','osv','Ubuntu','tar','0','1')`,
	} {
		if _, err := f.n.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	f.sub(t, account.Subscription{Name: "pkgs", Channel: "slack", Frequency: "instant", Filters: account.Filters{Products: []string{"sharpcompress", "npm:tar"}}})
	f.event(t, "CVE-2026-4", "kev_added")
	f.event(t, "CVE-2026-5", "kev_added")
	if n, err := f.n.MatchNew(t.Context()); err != nil || n != 1 {
		t.Fatalf("match: %d %v", n, err)
	}
}

// A large batch for one alert goes out in several Teams messages, each under
// the size and line limits, and a part the channel rejects does not take the
// other parts down with it.
func TestLargeTeamsBatchIsSplitAndPartsFailAlone(t *testing.T) {
	f := newFixture(t)
	long := strings.Repeat("Remote code execution in Acme Foo ", 12)
	for i := 0; i < 130; i++ {
		id := "CVE-2026-9" + strconv.Itoa(1000+i)
		if _, err := f.n.DB.Exec(`INSERT INTO cves(id,title,description,vendors,products,cvss_score) VALUES(?,?,'desc','["acme"]','["foo"]',9.8)`, id, long); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	var sizes []int
	var cves [][]string
	fail := true
	f.hooks["teams.example"] = func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		sizes = append(sizes, len(b))
		var ids []string
		for _, m := range regexp.MustCompile(`CVE-2026-9\d+`).FindAllString(string(b), -1) {
			if len(ids) == 0 || ids[len(ids)-1] != m {
				ids = append(ids, m)
			}
		}
		cves = append(cves, ids)
		// Reject the second message once.
		if len(sizes) == 2 && fail {
			fail = false
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		}
	}
	f.sub(t, account.Subscription{Name: "teams", Channel: "teams", Frequency: "instant", Target: "https://teams.example/hook", Filters: account.Filters{Vendors: []string{"acme"}}})
	for i := 0; i < 130; i++ {
		f.event(t, "CVE-2026-9"+strconv.Itoa(1000+i), "exploited_in_wild")
	}
	if _, err := f.n.MatchNew(t.Context()); err != nil {
		t.Fatal(err)
	}
	sent, err := f.n.SendDue(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(sizes) < 4 {
		t.Fatalf("posts=%d, want the batch split", len(sizes))
	}
	for i, n := range sizes {
		if n > maxTeamsBytes || len(cves[i]) > MaxLinesPerMessage {
			t.Fatalf("part %d: %d bytes, %d lines", i, n, len(cves[i]))
		}
	}
	var pending, done int
	f.n.DB.QueryRow(`SELECT count(*) FILTER (WHERE status='pending'), count(*) FILTER (WHERE status='sent') FROM deliveries`).Scan(&pending, &done)
	if pending != len(cves[1]) || done != 130-pending || sent != done {
		t.Fatalf("pending=%d sent=%d (returned %d), failed part had %d", pending, done, sent, len(cves[1]))
	}
	// The failed part alone is retried later.
	f.now = f.now.Add(time.Hour)
	if _, err = f.n.SendDue(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.n.DB.QueryRow(`SELECT count(*) FROM deliveries WHERE status='sent'`).Scan(&done)
	if done != 130 {
		t.Fatalf("after retry sent=%d", done)
	}
}

func TestMatchProductsAndInventory(t *testing.T) {
	c := Facts{Vendors: []string{"microsoft"}, Products: []string{"exchange_server"},
		Packages: []inventory.Pkg{{Ecosystem: "npm", Name: "tar", Introduced: "0", Fixed: "6.2.1"}}}
	for _, tc := range []struct {
		products []string
		want     bool
	}{
		{[]string{"Exchange"}, true}, {[]string{"Microsoft Exchange Server"}, true}, {[]string{"server"}, false},
		{[]string{"npm:tar"}, true}, {[]string{"tar"}, true}, {[]string{"npm:ta"}, false}, {[]string{"pypi:tar"}, false},
	} {
		if got := Match(account.Filters{Products: tc.products}, "x", c, nil); got != tc.want {
			t.Errorf("products %q: got %v, want %v", tc.products, got, tc.want)
		}
	}
	// A package's leading words do not match: "tar" is not "tar-fs".
	if Match(account.Filters{Products: []string{"tar"}}, "x", Facts{Packages: []inventory.Pkg{{Ecosystem: "npm", Name: "tar-fs"}}}, nil) {
		t.Error("tar must not match tar-fs")
	}
	inv := func(items ...inventory.Item) *inventory.Set { return inventory.NewSet(items) }
	f := account.Filters{Inventory: true}
	if Match(f, "x", c, nil) || Match(f, "x", c, inv()) {
		t.Error("an empty inventory matches nothing")
	}
	if !Match(f, "x", c, inv(inventory.Item{Kind: "product", Vendor: "Microsoft", Name: "Exchange Server"})) {
		t.Error("inventory product should match")
	}
	if !Match(f, "x", c, inv(inventory.Item{Kind: "package", Ecosystem: "npm", Name: "tar", Version: "6.1.0"})) {
		t.Error("inventory package in range should match")
	}
	if Match(f, "x", c, inv(inventory.Item{Kind: "package", Ecosystem: "npm", Name: "tar", Version: "7.0.0"})) {
		t.Error("inventory package outside the range must not match")
	}
	if Match(account.Filters{Inventory: true, KEVOnly: true}, "x", c, inv(inventory.Item{Kind: "product", Name: "exchange"})) {
		t.Error("other filters still apply")
	}
}

func TestMatchNewUsesOwnersInventory(t *testing.T) {
	f := newFixture(t)
	for _, q := range []string{
		`INSERT INTO cves(id,title,description) VALUES('CVE-2026-6','tar bug','desc')`,
		`INSERT INTO affected(cve_id,source,ecosystem,package,introduced,fixed) VALUES('CVE-2026-6','osv','npm','tar','0','6.2.1')`,
		`INSERT INTO cves(id,title,description) VALUES('CVE-2026-7','other','desc')`,
	} {
		if _, err := f.n.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	inv := inventory.Store{DB: f.n.DB}
	if _, _, err := inv.Add(t.Context(), f.user.ID, []inventory.Item{{Kind: "package", Ecosystem: "npm", Name: "tar", Version: "6.1.0"}}, "test", false); err != nil {
		t.Fatal(err)
	}
	f.sub(t, account.Subscription{Name: "inv", Channel: "slack", Frequency: "instant", Filters: account.Filters{Inventory: true}})
	f.event(t, "CVE-2026-6", "kev_added")
	f.event(t, "CVE-2026-7", "kev_added")
	if n, err := f.n.MatchNew(t.Context()); err != nil || n != 1 {
		t.Fatalf("match: %d %v", n, err)
	}
}
