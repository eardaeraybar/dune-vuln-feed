package web

import (
	"dune/internal/db"
	"dune/internal/store"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The overview's KEV cards count by KEV dates, so the lists they open must
// use the same dates, not the CVE's publish date.
func TestKEVCardsOpenTheListTheyCount(t *testing.T) {
	d, err := db.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct{ id, published, added, due string }{
		{"CVE-2019-0001", "2019-01-01", "2026-12-20", "2026-12-23"}, // old CVE, new in KEV
		{"CVE-2026-0002", "2026-12-20", "2026-12-21", "2027-01-05"}, // due on day 14: outside
		{"CVE-2026-0003", "2026-12-18", "2026-11-21", "2026-12-22"}, // added 31 days ago, due today
		{"CVE-2020-0004", "2020-01-01", "2022-01-01", "2022-02-01"},
	} {
		for _, q := range []string{
			`INSERT INTO cves(id,title,published) VALUES('` + c.id + `','x','` + c.published + `')`,
			`INSERT INTO kev(cve_id,date_added,due_date) VALUES('` + c.id + `','` + c.added + `','` + c.due + `')`,
			`INSERT INTO risk(cve_id,is_high_risk,reasons,since) VALUES('` + c.id + `',1,'["kev"]','2026-01-01')`,
		} {
			if _, err := d.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
	}
	s := Server{Store: store.Store{DB: d}, Now: func() time.Time { return now }}
	home := checkPage(t, s, "/", 200, `href="/high-risk?kev_since=2026-11-22"`, `href="/high-risk?kev_due=14"`, `href="/cves?since=2026-12-15"`)
	ids := regexp.MustCompile(`href="/cve/(CVE-[0-9-]+)"`)
	for path, want := range map[string]string{
		"/high-risk?kev_since=2026-11-22": "CVE-2019-0001 CVE-2026-0002",
		"/high-risk?kev_due=14":           "CVE-2019-0001 CVE-2026-0003",
	} {
		body := checkPage(t, s, path, 200, "<strong>2</strong> records", "KEV")
		for _, id := range strings.Fields(want) {
			if !strings.Contains(body, `/cve/`+id+`"`) {
				t.Errorf("%s lacks %s (has %v)", path, id, ids.FindAllString(body, -1))
			}
		}
		i := strings.Index(home, path)
		if i < 0 || !strings.Contains(home[i:i+300], `<span class="kpi-value">2</span>`) {
			t.Errorf("card for %s does not show 2", path)
		}
	}
	// Applying other filters keeps the KEV date filter; bad values are ignored.
	checkPage(t, s, "/high-risk?kev_due=14", 200, `name="kev_due" value="14"`, "next 14 days")
	for _, bad := range []string{"kev_due=0", "kev_due=x", "kev_since=x"} {
		checkPage(t, s, "/high-risk?"+bad, 200, "<strong>4</strong> records")
	}
}
