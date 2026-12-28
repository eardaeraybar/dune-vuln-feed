package web

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"dune/internal/db"
	"dune/internal/store"
)

func TestScoreAndPct(t *testing.T) {
	v, p := 9.8, 0.99912
	if score(1, &v) != "9.8" || score(2, nil) != "" || pct(&p) != "99.9%" || pct(nil) != "" {
		t.Fatalf("score=%q pct=%q", score(1, &v), pct(&p))
	}
}

func TestListRendersCVSSAndEPSSValues(t *testing.T) {
	d, err := db.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := store.Store{DB: d}
	cvss := 9.8
	if _, err = s.UpsertCVE(t.Context(), store.CVE{ID: "CVE-2025-1234", Title: "Example", CVSSScore: &cvss}); err != nil {
		t.Fatal(err)
	}
	pctl := 0.999
	if _, err = s.InsertEPSS(t.Context(), store.EPSS{CVEID: "CVE-2025-1234", Score: 0.94321, Percentile: &pctl, Date: "2026-12-19"}); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Exec(`INSERT INTO risk(cve_id,is_high_risk,reasons,since) VALUES('CVE-2025-1234',1,'["epss"]','2026-12-19')`); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	signedIn(t, Server{Store: s}).ServeHTTP(w, httptest.NewRequest("GET", "/high-risk", nil))
	body := w.Body.String()
	if strings.Contains(body, "%!") {
		t.Fatalf("format error in output: %s", body)
	}
	for _, want := range []string{">9.8</span>", ">94.3%</td>"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in list output", want)
		}
	}
	w = httptest.NewRecorder()
	signedIn(t, Server{Store: s}).ServeHTTP(w, httptest.NewRequest("GET", "/cve/CVE-2025-1234", nil))
	if b := w.Body.String(); strings.Contains(b, "%!") || !strings.Contains(b, "9.8") {
		t.Fatalf("detail CVSS not rendered: %s", b)
	}
}

func TestDisplayHelpers(t *testing.T) {
	if got := sentence("the password must not contain the username"); got != "The password must not contain the username." {
		t.Errorf("sentence: %q", got)
	}
	if got := sentence("username: 1–64 characters (a–z)"); got != "Username: 1–64 characters (a–z)" {
		t.Errorf("sentence keeps a closing parenthesis: %q", got)
	}
	if got := software(`logo\!_soft_comfort`); got != "logo! soft comfort" {
		t.Errorf("software: %q", got)
	}
	for in, want := range map[string]string{"fortinet,fortiweb": "fortinet fortiweb", "microsoft,exchange_server": "microsoft exchange server", "axios,axios": "axios", "npm:my_pkg": "npm:my_pkg"} {
		if got := inventoryLine(in); got != want {
			t.Errorf("inventoryLine(%q) = %q, want %q", in, got, want)
		}
	}
	if got := dateOnly("2026-12-21 21:31:42.0"); got != "2026-12-22" {
		t.Errorf("dateOnly (Cisco): %q", got)
	}
	l := []int{1, 2, 3, 4, 5}
	if h, r := head(2, l).([]int), tail(2, l).([]int); len(h) != 2 || len(r) != 3 {
		t.Errorf("head/tail: %v %v", h, r)
	}
	if h, r := head(3, l).([]int), tail(3, l).([]int); len(h) != 5 || len(r) != 0 {
		t.Errorf("a short rest stays visible: %v %v", h, r)
	}
	for raw, want := range map[[2]string]string{
		{"exploitdb", "https://www.exploit-db.com/exploits/50592"}:                                                    "Exploit-DB 50592",
		{"metasploit", "https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/multi/http/x.rb"}: "Metasploit exploits/multi/http/x",
		{"github", "https://github.com/a/b.git"}:                                                                      "a/b",
	} {
		u, _ := url.Parse(raw[1])
		if got := exploitName(store.Exploit{Kind: "exp", Source: raw[0]}, u); got != want {
			t.Errorf("exploitName(%s) = %q, want %q", raw[1], got, want)
		}
	}
	if got := strings.Join(vectorParts("CVSS:3.1/AV:N/AC:L"), "|"); got != "CVSS:3.1/|AV:N/|AC:L" {
		t.Errorf("vectorParts: %q", got)
	}
	if !titleFromDescription("A command injection in X allows…", "A command injection in X allows remote attackers to run code.") || titleFromDescription("Ivanti EPMM RCE", "A flaw in Ivanti EPMM") {
		t.Error("titleFromDescription")
	}
	if got := dateTime("2026-12-18T16:18:01.110"); got != "2026-12-18 19:18 TRT" {
		t.Errorf("dateTime without zone: %q", got)
	}
}

func TestSoftwareCell(t *testing.T) {
	list := []store.VendorProduct{{Vendor: "microsoft", Product: ".net_framework"}, {Product: "comos_web"}, {More: 78}}
	for _, c := range []struct {
		n    int
		more int
	}{{1, 0}, {2, 1}, {3, 79}} {
		if got := softwareMore(list[:c.n]); got != c.more {
			t.Errorf("softwareMore(%d entries) = %d, want %d", c.n, got, c.more)
		}
	}
	if got := softwareTitle(list); got != "microsoft .net framework, comos web, +78 more" {
		t.Errorf("softwareTitle = %q", got)
	}
}
