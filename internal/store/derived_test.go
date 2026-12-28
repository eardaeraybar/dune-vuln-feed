package store

import (
	"context"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"dune/internal/db"
	"dune/internal/search"
)

func derivedFixture(t *testing.T) Store {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	s := Store{DB: d}
	ctx := context.Background()
	f := func(v float64) *float64 { return &v }
	for _, c := range []CVE{
		{ID: "CVE-2024-0001", Title: "Apache remote code execution", Published: "2024-03-01T10:00:00.000", CVSSScore: f(9.8), Vendors: []string{"apache"}, Products: []string{"http_server"}, CWE: []string{"CWE-79"}},
		{ID: "CVE-2024-0002", Title: "Microsoft Exchange bug", Published: "2024-03-02T10:00:00.000", CVSSScore: f(7.5), Vendors: []string{"microsoft"}, Products: []string{"exchange_server"}, References: []Reference{{URL: "https://x/patch", Tags: []string{"Patch"}}}},
		{ID: "CVE-2023-0003", Title: "lodash prototype pollution", Published: "2023-05-01T10:00:00.000", CVSSScore: f(5.0)},
	} {
		if _, err = s.UpsertCVE(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		`INSERT INTO kev(cve_id,date_added,vendor_project,product) VALUES('CVE-2024-0001','2024-03-05','Apache','HTTP Server')`,
		`INSERT INTO exploits(cve_id,kind,source,url,first_seen) VALUES('CVE-2024-0002','poc','github','https://github.com/a/b','2024-03-03')`,
		`INSERT INTO signals(cve_id,source,kind,value,url,first_seen,updated_at) VALUES('CVE-2024-0002','vulnrichment','ssvc','{"exploitation":"poc","automatable":"yes"}','','x','x')`,
		`INSERT INTO affected(cve_id,source,ecosystem,package,introduced,fixed) VALUES('CVE-2023-0003','osv','npm','lodash','0','4.17.21')`,
		`INSERT INTO epss(cve_id,score,percentile,date) VALUES('CVE-2024-0001',0.05,0.9,'2024-03-01'),('CVE-2024-0001',0.30,0.97,'2024-03-02'),('CVE-2024-0001',0.60,0.99,'2024-03-03')`,
		`INSERT INTO epss(cve_id,score,percentile,date) VALUES('CVE-2024-0002',0.20,0.96,'2024-03-01'),('CVE-2024-0002',0.25,0.97,'2024-03-02')`,
		`INSERT INTO events(cve_id,type,payload,created_at) VALUES('CVE-2024-0002','poc_published','{}','2024-03-03T00:00:00Z')`,
	} {
		if _, err = d.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	return s
}

func TestRescoreAllAndGetScore(t *testing.T) {
	s := derivedFixture(t)
	ctx := context.Background()
	// Before rescoring, GetScore computes on the fly without storing.
	live, err := s.GetScore(ctx, "CVE-2024-0001")
	if err != nil || live.Score != 90 {
		t.Fatalf("live=%+v err=%v", live, err)
	}
	var n int
	s.DB.QueryRow(`SELECT count(*) FROM scores`).Scan(&n)
	if n != 0 {
		t.Fatalf("GetScore stored rows: %d", n)
	}
	var progress []int
	done, err := s.RescoreAll(ctx, 2, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), func(n int) { progress = append(progress, n) })
	if err != nil || done != 3 || len(progress) != 2 {
		t.Fatalf("done=%d progress=%v err=%v", done, progress, err)
	}
	want := map[string]struct {
		score                 int
		crossed, exploit, kev string
	}{
		// KEV 40 + EPSS 0.60 25 + CVSS 9.8 25 + no fix 5
		"CVE-2024-0001": {90, "2024-03-02", "", "2024-03-05"},
		// PoC 20 + EPSS 0.25 20 + CVSS 7.5 19 + automatable 5; patched
		"CVE-2024-0002": {64, "", "2024-03-03T00:00:00Z", ""},
		// CVSS 5.0 13; fixed version known
		"CVE-2023-0003": {13, "", "", ""},
	}
	for id, w := range want {
		d, err := s.GetScore(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if d.Score != w.score || d.EPSSCrossed != w.crossed || d.ExploitSeen != w.exploit || d.KEVAdded != w.kev || len(d.Components) != 5 {
			t.Errorf("%s: %+v", id, d)
		}
	}
	// KEV vendor/product names are indexed alongside NVD ones.
	rows, err := s.DB.Query(`SELECT kind||':'||value FROM cve_index WHERE cve_id='CVE-2024-0001'`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var v string
		rows.Scan(&v)
		got = append(got, v)
	}
	rows.Close()
	sort.Strings(got)
	if strings.Join(got, ",") != "cwe:CWE-79,product:http_server,product_key:httpserver,vendor:apache,vendor_key:apache" {
		t.Fatalf("index=%v", got)
	}
	// Rescoring is idempotent: unchanged rows are not rewritten.
	if _, err = s.RescoreAll(ctx, 10, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), nil); err != nil {
		t.Fatal(err)
	}
	s.DB.QueryRow(`SELECT count(*) FROM scores WHERE updated_at LIKE '2027%'`).Scan(&n)
	if n != 0 {
		t.Fatalf("rewrote %d unchanged rows", n)
	}
}

func TestListHighRiskStructuredSearch(t *testing.T) {
	s := derivedFixture(t)
	ctx := context.Background()
	if _, err := s.RescoreAll(ctx, 100, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	ids := func(f ListFilter) []string {
		t.Helper()
		f.All = true
		items, total, err := s.ListHighRisk(ctx, f, 1, 50)
		if err != nil {
			t.Fatalf("%+v: %v", f, err)
		}
		if total != len(items) {
			t.Fatalf("total=%d items=%d", total, len(items))
		}
		out := []string{}
		for _, it := range items {
			out = append(out, it.ID)
		}
		return out
	}
	for _, tc := range []struct {
		q    string
		want []string
	}{
		{"vendor:Apache", []string{"CVE-2024-0001"}},
		{"vendor:apache product:http_server", []string{"CVE-2024-0001"}},
		{"vendor:apache product:exchange_server", []string{}},
		{"cwe:79", []string{"CVE-2024-0001"}},
		{"year:2023", []string{"CVE-2023-0003"}},
		{"cvss:>=7 kev:false", []string{"CVE-2024-0002"}},
		{"epss:>0.5", []string{"CVE-2024-0001"}},
		{"score:>=60 patch:true", []string{"CVE-2024-0002"}},
		{"package:npm/lodash", []string{"CVE-2023-0003"}},
		{"package:lodash", []string{"CVE-2023-0003"}},
		{"package:PyPI/lodash", []string{}},
		{"poc:true", []string{"CVE-2024-0002"}},
		{"exploit:true itw:false", []string{"CVE-2024-0002"}},
		{"itw:true", []string{"CVE-2024-0001"}},
		{`"remote code" apache`, []string{"CVE-2024-0001"}},
		{"cve-2023-0003", []string{"CVE-2023-0003"}},
		{"unknown:thing", []string{}},
		{"100%_ \\", []string{}},
	} {
		got := ids(ListFilter{Query: tc.q, Sort: "score"})
		if len(got) != len(tc.want) || (len(got) > 0 && got[0] != tc.want[0]) {
			t.Errorf("q=%q got %v want %v", tc.q, got, tc.want)
		}
	}
	// Sorting by score puts the highest first and returns score fields.
	items, _, err := s.ListHighRisk(ctx, ListFilter{All: true, Sort: "score"}, 1, 50)
	if err != nil || len(items) != 3 || items[0].ID != "CVE-2024-0001" || items[0].Score == nil || *items[0].Score != 90 || len(items[0].ScoreComponents) != 5 {
		t.Fatalf("sorted=%+v err=%v", items, err)
	}
	if items[2].ID != "CVE-2023-0003" {
		t.Fatalf("last=%s", items[2].ID)
	}
	// Browse terms are ANDed with the query.
	got := ids(ListFilter{Query: "exchange", Terms: search.Query{Vendors: []string{"microsoft"}}})
	if len(got) != 1 || got[0] != "CVE-2024-0002" {
		t.Fatalf("terms=%v", got)
	}
	// Trending / archive / attention filters.
	if got = ids(ListFilter{ActiveSince: "2024-03-04"}); len(got) != 1 || got[0] != "CVE-2024-0001" {
		t.Fatalf("active=%v", got)
	}
	if got = ids(ListFilter{PublishedOn: "2024-03-02"}); len(got) != 1 || got[0] != "CVE-2024-0002" {
		t.Fatalf("published on=%v", got)
	}
	if got = ids(ListFilter{PublishedOn: "nope"}); len(got) != 0 {
		t.Fatalf("bad day=%v", got)
	}
	if got = ids(ListFilter{AttentionSince: "2024-03-03", AttentionKEVSince: "2099-01-01"}); len(got) != 1 || got[0] != "CVE-2024-0002" {
		t.Fatalf("attention=%v", got)
	}
	if got = ids(ListFilter{AttentionSince: "2024-03-02", AttentionKEVSince: "2024-03-01", Sort: "score"}); len(got) != 2 || got[0] != "CVE-2024-0001" {
		t.Fatalf("attention kev=%v", got)
	}
}

func TestDiscoveryQueries(t *testing.T) {
	s := derivedFixture(t)
	ctx := context.Background()
	if _, err := s.RescoreAll(ctx, 100, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	days, err := s.ArchiveDays(ctx, "2024-03-01", "2024-03-04")
	if err != nil || len(days) != 3 || days[0].Day != "2024-03-03" || days[0].Events != 1 || days[2].Published != 1 {
		t.Fatalf("days=%+v err=%v", days, err)
	}
	ev, err := s.ListEventsBetween(ctx, "2024-03-03", "2024-03-04", nil, 0, 0)
	if err != nil || len(ev) != 1 || ev[0].Title != "Microsoft Exchange bug" {
		t.Fatalf("events=%+v err=%v", ev, err)
	}
	prods, err := s.VendorProducts(ctx, "apache", 0)
	if err != nil || len(prods) != 1 || prods[0].Name != "http_server" || prods[0].Count != 1 {
		t.Fatalf("products=%+v err=%v", prods, err)
	}
}
