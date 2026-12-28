package web

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"dune/internal/account"
	"dune/internal/db"
	"dune/internal/store"
)

// upload posts a multipart import form as b.
func upload(b *browser, csrf, filename, body string) *httptest.ResponseRecorder {
	b.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("csrf", csrf)
	mw.WriteField("replace", "1")
	fw, _ := mw.CreateFormFile("file", filename)
	fw.Write([]byte(body))
	mw.Close()
	r := httptest.NewRequest("POST", "/inventory/import", &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	for k, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	w := httptest.NewRecorder()
	b.h.ServeHTTP(w, r)
	return w
}

func TestInventoryImportListDelete(t *testing.T) {
	s, rs := authServer(t)
	// Pages read through a read-only pool in production; writes must not.
	path := t.TempDir() + "/inv.db"
	w0, err := db.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w0.Close() })
	ro, err := db.OpenReader(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ro.Close() })
	s.Store, s.Accounts = store.Store{DB: ro}, account.Store{DB: w0}
	alice := signIn(t, s, rs, "alice@x")
	bob := signIn(t, s, rs, "bob@x")
	lock := `{"lockfileVersion":3,"packages":{"":{},"node_modules/tar":{"version":"6.1.0"},"node_modules/lodash":{"version":"4.17.20"}}}`
	w := upload(alice, alice.csrf("/inventory"), "package-lock.json", lock)
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "added=2") {
		t.Fatalf("import: %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	page := alice.do("GET", w.Header().Get("Location"), nil).Body.String()
	for _, want := range []string{"Imported package-lock.json: 2 added", "lodash", "6.1.0"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// Re-importing the same file name replaces it.
	upload(alice, alice.csrf("/inventory"), "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/tar":{"version":"7.0.0"}}}`)
	if n, _ := s.inventory().Count(t.Context(), 1); n != 1 {
		t.Errorf("after replace: %d items, want 1", n)
	}
	// Manual entries; other users see the shared inventory but cannot change it.
	w = alice.do("POST", "/inventory/import", url.Values{"items": {"Acme, Widgetron\nGizmoOS"}, "csrf": {alice.csrf("/inventory")}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("manual: %d %s", w.Code, w.Body)
	}
	if b := bob.do("GET", "/inventory", nil).Body.String(); !strings.Contains(b, "GizmoOS") || strings.Contains(b, "/inventory/delete") || strings.Contains(b, "/inventory/import") || strings.Contains(b, "/subscriptions/new") {
		t.Error("bob must see the shared inventory without the controls")
	}
	itemID := func(name string) string {
		var id string
		if err := s.Store.DB.QueryRow(`SELECT id FROM inventory WHERE user_id=1 AND name=?`, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	w = bob.do("POST", "/inventory/delete", url.Values{"id": {itemID("Widgetron")}, "csrf": {bob.csrf("/inventory")}})
	if n, _ := s.inventory().Count(t.Context(), 1); n != 3 || w.Code != http.StatusForbidden {
		t.Errorf("bob deleted a shared item: %d, %d left", w.Code, n)
	}
	w = alice.do("POST", "/inventory/delete", url.Values{"id": {itemID("Widgetron")}, "csrf": {alice.csrf("/inventory")}})
	if n, _ := s.inventory().Count(t.Context(), 1); n != 2 {
		t.Errorf("after deleting one item: %d", n)
	}
	// Bad files are reported, not stored.
	w = upload(alice, alice.csrf("/inventory"), "x.json", `{"name":"app"}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "unknown JSON") {
		t.Errorf("bad file: %d", w.Code)
	}
	// The alert form offers the inventory filter and saves it.
	if !strings.Contains(alice.do("GET", "/subscriptions/new", nil).Body.String(), `name="inventory"`) {
		t.Error("alert form lacks the inventory switch")
	}
	w = alice.do("POST", "/subscriptions", url.Values{"name": {"inv"}, "channel": {"webhook"}, "frequency": {"instant"}, "target": {"https://example.com/hook"}, "inventory": {"1"}, "csrf": {alice.csrf("/subscriptions/new")}})
	if w.Code != http.StatusSeeOther && w.Code != http.StatusOK {
		t.Fatalf("create alert: %d %s", w.Code, w.Body)
	}
	subs, _ := s.Accounts.ListSubscriptions(t.Context(), 1)
	if len(subs) != 1 || !subs[0].Filters.Inventory {
		t.Fatalf("alert not saved with inventory filter: %+v", subs)
	}
	if !strings.Contains(alice.do("GET", "/account", nil).Body.String(), "My inventory") {
		t.Error("alert list does not show the inventory filter")
	}
	// Pause and resume from the list.
	alice.do("POST", "/subscriptions/"+strconv.FormatInt(subs[0].ID, 10)+"/toggle", url.Values{"csrf": {alice.csrf("/account")}})
	if got, _ := s.Accounts.GetSubscription(t.Context(), 1, subs[0].ID); got.Active {
		t.Error("toggle did not pause the alert")
	}
	if w := bob.do("POST", "/subscriptions/"+strconv.FormatInt(subs[0].ID, 10)+"/toggle", url.Values{"csrf": {bob.csrf("/account")}}); w.Code != http.StatusForbidden {
		t.Errorf("bob toggled alice's alert: %d", w.Code)
	}

	// CVE pages and the overview show what touches the inventory (tar 7.0.0).
	ws := store.Store{DB: w0}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, id := range []string{"CVE-2026-3000", "CVE-2026-3001", "CVE-2026-3002"} {
		if _, err := ws.UpsertCVE(t.Context(), store.CVE{ID: id, Title: "t " + id, Description: "d"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		`INSERT INTO affected(cve_id,source,ecosystem,package,introduced,fixed) VALUES('CVE-2026-3000','osv','npm','tar','0','7.5.0'),('CVE-2026-3001','osv','npm','lodash','0','4.17.21')`,
		`INSERT INTO kev(cve_id,date_added) VALUES('CVE-2026-3000','2026-12-16')`,
		`INSERT INTO events(cve_id,type,payload,created_at) VALUES('CVE-2026-3000','kev_added','{}','` + now + `'),('CVE-2026-3001','new_cve','{}','` + now + `')`,
	} {
		if _, err := w0.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := w0.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.RefreshDerived(t.Context(), tx, "CVE-2026-3000", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if page := alice.do("GET", "/cve/CVE-2026-3000", nil).Body.String(); !strings.Contains(page, "Affects your inventory") || !strings.Contains(page, "tar") {
		t.Error("CVE page does not show the inventory hit")
	}
	page = alice.do("GET", "/cve/CVE-2026-3001", nil).Body.String()
	if strings.Contains(page, "Affects your inventory") || !strings.Contains(page, "npm:lodash") {
		t.Error("CVE page does not offer to add lodash")
	}
	if !strings.Contains(bob.do("GET", "/cve/CVE-2026-3000", nil).Body.String(), "Affects your inventory") {
		t.Error("bob does not see the shared inventory on a CVE page")
	}
	if b := bob.do("GET", "/cve/CVE-2026-3001", nil).Body.String(); strings.Contains(b, "/inventory/import") || strings.Contains(b, "/subscriptions/new") {
		t.Error("CVE page offers bob changes")
	}
	w = alice.do("POST", "/inventory/import", url.Values{"items": {"npm:lodash\n"}, "back": {"/cve/CVE-2026-3001"}, "source": {"Added from CVE pages"}, "csrf": {alice.csrf("/cve/CVE-2026-3001")}})
	if loc := w.Header().Get("Location"); loc != "/cve/CVE-2026-3001?inv=added" {
		t.Errorf("add from CVE page went to %q", loc)
	}
	w = alice.do("POST", "/inventory/import", url.Values{"items": {"npm:x"}, "back": {"https://evil.example/"}, "csrf": {alice.csrf("/inventory")}})
	if loc := w.Header().Get("Location"); !strings.HasPrefix(loc, "/inventory?") {
		t.Errorf("open redirect: %q", loc)
	}
	forgetInventory(1)
	home := alice.do("GET", "/", nil).Body.String()
	if !strings.Contains(home, "Your Inventory") || !strings.Contains(home, "CVE-2026-3000") {
		t.Error("overview lacks the inventory card")
	}
	if !strings.Contains(bob.do("GET", "/", nil).Body.String(), "Your Inventory") {
		t.Error("bob's overview lacks the shared inventory card")
	}

	// CVE lists: the "My inventory" filter keeps only matching CVEs and
	// rows that match are marked.
	forgetInventory(1)
	all := alice.do("GET", "/cves", nil).Body.String()
	if !strings.Contains(all, `href="/cves?inv=1"`) || !strings.Contains(all, "In your inventory: npm:tar") {
		t.Error("CVE list lacks the inventory switch or the row mark")
	}
	only := alice.do("GET", "/cves?inv=1", nil).Body.String()
	if !strings.Contains(only, "CVE-2026-3000") || strings.Contains(only, "CVE-2026-3002") {
		t.Error("inventory filter did not narrow the list")
	}
	if !strings.Contains(only, `<span class="af-key">Only</span> My inventory`) {
		t.Error("inventory filter is not shown as active")
	}
	if b := bob.do("GET", "/cves?inv=1", nil).Body.String(); !strings.Contains(b, "CVE-2026-3000") || strings.Contains(b, "CVE-2026-3002") || strings.Contains(b, "/subscriptions/new") {
		t.Error("bob's inventory filter does not use the shared inventory")
	}
	tr := alice.do("GET", "/trending?inv=1", nil).Body.String()
	if !strings.Contains(tr, "CVE-2026-3000") || !strings.Contains(tr, "in your inventory only") {
		t.Error("trending inventory scope does not work")
	}
	if !strings.Contains(tr, `title="Added to CISA KEV`) {
		t.Error("trending lacks the short reason badges")
	}
}

func TestDescribeAlert(t *testing.T) {
	v := subView{Subscription: account.Subscription{Channel: "teams", Filters: account.Filters{
		Inventory: true, Vendors: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}, MinCVSS: 9, KEVOnly: true,
		EventTypes: []string{"kev_added", "odd_type"},
	}}}
	describe(&v)
	if len(v.Scope) != maxScopeChips || v.More != 2 || v.Scope[0].Kind != "inv" {
		t.Errorf("scope = %+v, more %d", v.Scope, v.More)
	}
	if strings.Join(v.Conds, "|") != "CVSS ≥ 9|In CISA KEV" || strings.Join(v.Events, "|") != "Added to CISA KEV|odd_type" || v.ChannelLabel != "Microsoft Teams" {
		t.Errorf("conds %v events %v channel %q", v.Conds, v.Events, v.ChannelLabel)
	}
}
