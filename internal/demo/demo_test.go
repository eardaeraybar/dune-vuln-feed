package demo

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"dune/internal/account"
	"dune/internal/db"
	"dune/internal/notify"
	"dune/internal/store"
	"dune/internal/web"
)

// Every page a visitor can reach from the menu opens with the sample data.
func TestDemoPagesOpen(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "demo.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = Load(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	if err = account.ValidatePassword(Username, Password); err != nil {
		t.Errorf("demo password: %v", err)
	}
	accounts := account.Store{DB: d}
	site := web.Server{Store: store.Store{DB: d}, Accounts: accounts, Notifier: &notify.Notifier{DB: d, Accounts: accounts, HTTP: HTTP},
		Now: func() time.Time { return Now }}
	srv := httptest.NewServer(site.Handler())
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	get := func(path string) string {
		t.Helper()
		res, err := c.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != http.StatusOK {
			t.Errorf("%s: %d", path, res.StatusCode)
		}
		return string(b)
	}
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(get("/login"))
	if csrf == nil {
		t.Fatal("no csrf field on /login")
	}
	res, err := c.PostForm(srv.URL+"/login", url.Values{"username": {Username}, "password": {Password}, "csrf": {csrf[1]}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	home := get("/")
	if !strings.Contains(home, "CVE-2026-") {
		t.Error("the overview lists no CVE")
	}
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`href="(/[a-z][a-z/-]*)"`).FindAllStringSubmatch(home, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			get(m[1])
		}
	}
	if len(seen) < 6 {
		t.Errorf("only %d menu links: %v", len(seen), seen)
	}
	if _, err = HTTP.Get("https://example.com/"); err == nil {
		t.Error("the demo can reach the network")
	}
}
