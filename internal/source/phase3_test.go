package source_test

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dune/internal/db"
	"dune/internal/source"
	"dune/internal/source/advisoryfeeds"
	"dune/internal/source/circl"
	"dune/internal/source/csaf"
	"dune/internal/source/cveorg"
	"dune/internal/source/epss"
	"dune/internal/source/euvd"
	"dune/internal/source/exploitdb"
	"dune/internal/source/metasploit"
	"dune/internal/source/nuclei"
	"dune/internal/source/nvd"
	"dune/internal/source/osv"
	"dune/internal/source/p0itw"
	"dune/internal/source/sourcetest"
	"dune/internal/store"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "phase3", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var clock = func() time.Time { return time.Date(2026, 12, 19, 20, 0, 0, 0, time.UTC) }

func setup(t *testing.T, known ...string) store.Store {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "p3.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st := store.Store{DB: d}
	for _, id := range known {
		if _, err := st.UpsertCVE(context.Background(), store.CVE{ID: id, Title: id + " title", Description: "nvd description"}); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func client(r *sourcetest.Router) *source.HTTPClient {
	return &source.HTTPClient{Client: sourcetest.Client(r), Retries: -1}
}

func count(t *testing.T, st store.Store, q string, args ...any) int {
	t.Helper()
	var n int
	if err := st.DB.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

func run(t *testing.T, s source.Source) {
	t.Helper()
	if err := s.Fetch(context.Background(), time.Time{}); err != nil {
		t.Fatalf("%s: %v", s.Name(), err)
	}
}

func TestExploitSourcesAttachOnlyToKnownCVEs(t *testing.T) {
	st := setup(t, "CVE-2024-3400")
	r := &sourcetest.Router{Bodies: map[string]string{
		"https://x.invalid/edb.csv":     fixture(t, "exploitdb.csv"),
		"https://x.invalid/msf.json":    fixture(t, "metasploit.json"),
		"https://x.invalid/nuclei.json": fixture(t, "nuclei.json"),
	}}
	run(t, &exploitdb.Source{Store: st, Client: client(r), URL: "https://x.invalid/edb.csv", Now: clock})
	run(t, &metasploit.Source{Store: st, Client: client(r), URL: "https://x.invalid/msf.json", Now: clock})
	run(t, &nuclei.Source{Store: st, Client: client(r), URL: "https://x.invalid/nuclei.json", Now: clock})
	if n := count(t, st, `SELECT count(*) FROM exploits WHERE cve_id='CVE-2024-3400' AND kind='exp' AND source='exploitdb'`); n != 1 {
		t.Errorf("exploitdb rows %d", n)
	}
	if n := count(t, st, `SELECT count(*) FROM exploits WHERE cve_id='CVE-2024-3400' AND kind='exp' AND source='metasploit'`); n != 1 {
		t.Errorf("metasploit rows %d", n)
	}
	if n := count(t, st, `SELECT count(*) FROM signals WHERE cve_id='CVE-2024-3400' AND kind='nuclei'`); n != 1 {
		t.Errorf("nuclei signal %d", n)
	}
	if n := count(t, st, `SELECT count(*) FROM cves`); n != 1 {
		t.Errorf("exploit sources must not create CVEs: %d", n)
	}
	// Second run is idempotent.
	run(t, &exploitdb.Source{Store: st, Client: client(r), URL: "https://x.invalid/edb.csv", Now: clock})
	if n := count(t, st, `SELECT count(*) FROM exploits`); n != 2 {
		t.Errorf("exploits after rerun %d", n)
	}
}

func TestITWSources(t *testing.T) {
	st := setup(t, "CVE-2023-54428")
	r := &sourcetest.Router{Bodies: map[string]string{
		"https://p0.invalid/htmlview":                             fixture(t, "p0_htmlview.html"),
		"https://p0.invalid/export?format=csv&gid=0":              fixture(t, "p0_intro.csv"),
		"https://p0.invalid/export?format=csv&gid=1190662839":     fixture(t, "p0_tab.csv"),
		"https://euvd.invalid/exploitedvulnerabilities?size=100":  fixture(t, "euvd_exploited.json"),
		"https://euvd.invalid/search?fromScore=0&page=0&size=100": fixture(t, "euvd_search.json"),
	}}
	run(t, &p0itw.Source{Store: st, Client: client(r), Base: "https://p0.invalid", Now: clock})
	run(t, &euvd.Source{Store: st, Client: client(r), Base: "https://euvd.invalid", Pages: 1, Now: clock})
	for src, want := range map[string]int{"p0itw": 3, "euvd": 1} {
		if n := count(t, st, `SELECT count(*) FROM signals WHERE kind='itw' AND source=?`, src); n != want {
			t.Errorf("%s itw signals %d, want %d", src, n, want)
		}
	}
	if n := count(t, st, `SELECT count(*) FROM signals WHERE cve_id='CVE-2024-3400' AND kind='itw'`); n != 2 {
		t.Errorf("CVE-2024-3400 should have p0 + euvd signals, got %d", n)
	}
	if n := count(t, st, `SELECT count(*) FROM signals WHERE kind='euvd_id'`); n != 1 {
		t.Errorf("euvd ids %d", n)
	}
	if p0 := r.Seen; len(p0) == 0 {
		t.Fatal("no requests")
	}
}

func TestCVEOrgFillsStubAndRecordsSSVC(t *testing.T) {
	st := setup(t)
	r := &sourcetest.Router{Bodies: map[string]string{
		"https://d.invalid/delta.json": fixture(t, "cveorg_delta.json"),
		"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/3xxx/CVE-2024-3400.json": fixture(t, "CVE-2024-3400.json"),
	}}
	s := &cveorg.Source{Store: st, Client: client(r), DeltaURL: "https://d.invalid/delta.json", Now: func() time.Time { return time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC) }}
	run(t, s)
	c, err := st.GetCVE(context.Background(), "CVE-2024-3400")
	if err != nil {
		t.Fatal(err)
	}
	if c.Description == "" || len(c.Vendors) == 0 || c.CVSSScore == nil || *c.CVSSScore != 10 {
		t.Fatalf("CNA fill: %+v", c)
	}
	if n := count(t, st, `SELECT needs_nvd FROM cves WHERE id='CVE-2024-3400'`); n != 1 {
		t.Error("CNA fill must leave the NVD lookup pending")
	}
	if n := count(t, st, `SELECT count(*) FROM signals WHERE source='vulnrichment' AND kind='itw'`); n != 1 {
		t.Error("SSVC exploitation=active must give an itw signal")
	}
	// NVD data is never overwritten by CNA data.
	if _, err = st.DB.Exec(`UPDATE cves SET description='from nvd', title='NVD' WHERE id='CVE-2024-3400'`); err != nil {
		t.Fatal(err)
	}
	if _, err = st.DB.Exec(`DELETE FROM kv_state`); err != nil {
		t.Fatal(err)
	}
	run(t, s)
	c, _ = st.GetCVE(context.Background(), "CVE-2024-3400")
	if c.Description != "from nvd" {
		t.Fatal("CNA overwrote NVD description")
	}
	if got := cveorg.RecordURL("CVE-2026-118130"); got != "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/118xxx/CVE-2026-118130.json" {
		t.Errorf("RecordURL = %s", got)
	}
	if got := cveorg.RecordURL("CVE-2024-0001"); got != "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/0xxx/CVE-2024-0001.json" {
		t.Errorf("RecordURL = %s", got)
	}
}

func TestOSVAffectedAndGHSA(t *testing.T) {
	st := setup(t, "CVE-2025-54121")
	r := &sourcetest.Router{Bodies: map[string]string{
		"https://osv.invalid/modified_id.csv":               fixture(t, "osv_modified.csv"),
		"https://osv.invalid/PyPI/GHSA-2c2j-9gv5-cj73.json": fixture(t, "osv_GHSA-2c2j-9gv5-cj73.json"),
	}}
	run(t, &osv.Source{Store: st, Client: client(r), Base: "https://osv.invalid", Ecosystems: []string{"PyPI", "npm"}, Now: clock})
	if n := count(t, st, `SELECT count(*) FROM affected WHERE cve_id='CVE-2025-54121' AND ecosystem='PyPI' AND fixed<>''`); n == 0 {
		t.Error("no fixed version stored")
	}
	if n := count(t, st, `SELECT count(*) FROM advisories WHERE source='ghsa'`); n != 1 {
		t.Errorf("ghsa advisories %d", n)
	}
	for _, u := range r.Seen {
		if u == "https://osv.invalid/npm/MAL-2026-1.json" || u == "https://osv.invalid/PyPI/OLD-1.json" {
			t.Errorf("fetched %s (malware or before cursor)", u)
		}
	}
}

func TestCSAFAdvisoriesAndVEXSkip(t *testing.T) {
	st := setup(t, "CVE-2026-149932", "CVE-2024-3400")
	r := &sourcetest.Router{Bodies: map[string]string{
		"https://ics.invalid/changes.csv":              fixture(t, "csaf_changes.csv"),
		"https://ics.invalid/2026/icsa-26-351-09.json": fixture(t, "csaf_doc.json"),
		"https://vex.invalid/changes.csv":              fixture(t, "vex_changes.csv"),
		"https://vex.invalid/2024/cve-2024-3400.json":  fixture(t, "csaf_doc.json"),
	}}
	run(t, &csaf.Source{Store: st, Client: client(r), Now: clock, Providers: []csaf.Provider{
		{Name: "cisa-ics", Directory: "https://ics.invalid/"},
		{Name: "vex", Directory: "https://vex.invalid/", PerCVE: true},
	}})
	var status, link string
	if err := st.DB.QueryRow(`SELECT status,url FROM advisories WHERE source='cisa-ics' AND cve_id='CVE-2026-149932'`).Scan(&status, &link); err != nil {
		t.Fatal(err)
	}
	if status != "affected 1 · vendor fix" || link != "https://www.cisa.gov/news-events/ics-advisories/icsa-26-351-09" {
		t.Errorf("status %q url %q", status, link)
	}
	for _, u := range r.Seen {
		if u == "https://vex.invalid/2026/cve-2026-99999.json" || u == "https://ics.invalid/2026/old.json" {
			t.Errorf("fetched %s", u)
		}
	}
}

// Microsoft's CSAF exploit_status "Exploited:Yes" becomes an itw signal, and
// the CVE is tracked even before any other source knows it. Providers without
// an HTML self reference link to their advisory page.
func TestCSAFExploitedFlagAndPageLink(t *testing.T) {
	st := setup(t, "CVE-2026-0602", "CVE-2026-0700")
	r := &sourcetest.Router{Bodies: map[string]string{
		"https://ms.invalid/changes.csv":                  fixture(t, "msrc_csaf_changes.csv"),
		"https://ms.invalid/2026/msrc_cve-2026-0601.json": fixture(t, "msrc_csaf_exploited.json"),
		"https://ms.invalid/2026/msrc_cve-2026-0602.json": fixture(t, "msrc_csaf_quiet.json"),
		"https://ncsc.invalid/changes.csv":                fixture(t, "ncsc_changes.csv"),
		"https://ncsc.invalid/2026/ncsc-2026-0900.json":   fixture(t, "ncsc_doc.json"),
	}}
	run(t, &csaf.Source{Store: st, Client: client(r), Now: clock, Providers: []csaf.Provider{
		{Name: "msrc", Directory: "https://ms.invalid/"},
		{Name: "ncsc-nl", Directory: "https://ncsc.invalid/", Page: "https://advisories.ncsc.nl/advisory?id=%s"},
	}})
	if n := count(t, st, `SELECT count(*) FROM cves WHERE id='CVE-2026-0601'`); n != 1 {
		t.Error("exploited Microsoft CVE not tracked")
	}
	var value, link string
	if err := st.DB.QueryRow(`SELECT value,url FROM signals WHERE source='msrc' AND kind='itw' AND cve_id='CVE-2026-0601'`).Scan(&value, &link); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(value, "Exploited:Yes") || link != "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-0601" {
		t.Errorf("signal value %q url %q", value, link)
	}
	if n := count(t, st, `SELECT count(*) FROM advisories WHERE source='msrc' AND advisory_id='msrc_CVE-2026-0602' AND status='fixed 1'`); n != 1 {
		t.Error("non-exploited Microsoft advisory missing")
	}
	if n := count(t, st, `SELECT count(*) FROM signals WHERE cve_id='CVE-2026-0602'`); n != 0 {
		t.Error("Exploited:No produced a signal")
	}
	if err := st.DB.QueryRow(`SELECT url FROM advisories WHERE source='ncsc-nl' AND cve_id='CVE-2026-0700'`).Scan(&link); err != nil {
		t.Fatal(err)
	}
	if link != "https://advisories.ncsc.nl/advisory?id=NCSC-2026-0900" {
		t.Errorf("ncsc link %q", link)
	}
}

func TestCSAFExploitedParsing(t *testing.T) {
	type threat = struct {
		Category string `json:"category"`
		Details  string `json:"details"`
	}
	for details, want := range map[string]bool{
		"Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation Detected": true,
		"Exploited:Yes": true,
		"Publicly Disclosed:Yes;Exploited:No;Latest Software Release:Exploitation More Likely": false,
		"Not Exploited:Yes?": false,
	} {
		got := csaf.Exploited([]threat{{Category: "exploit_status", Details: details}}) != ""
		if got != want {
			t.Errorf("%q: %v, want %v", details, got, want)
		}
	}
	if csaf.Exploited([]threat{{Category: "impact", Details: "Exploited:Yes"}}) != "" {
		t.Error("only exploit_status counts")
	}
}

func TestAdvisoryFeedsParseAllFormats(t *testing.T) {
	st := setup(t, "CVE-2026-137157")
	r := &sourcetest.Router{Bodies: map[string]string{
		"https://f.invalid/jvn":  fixture(t, "jvn.rdf"),
		"https://f.invalid/cert": fixture(t, "certcc.xml"),
		"https://f.invalid/fd":   fixture(t, "fulldisclosure.rss"),
	}}
	run(t, &advisoryfeeds.Source{Store: st, Client: client(r), Now: clock, Feeds: []advisoryfeeds.Feed{{Name: "jvn", URL: "https://f.invalid/jvn"}, {Name: "certcc", URL: "https://f.invalid/cert"}, {Name: "fulldisclosure", URL: "https://f.invalid/fd"}}})
	for _, src := range []string{"jvn", "certcc", "fulldisclosure"} {
		if n := count(t, st, `SELECT count(*) FROM news_items WHERE source=? AND title<>'' AND url LIKE 'http%'`, src); n != 3 {
			t.Errorf("%s items %d", src, n)
		}
	}
	if n := count(t, st, `SELECT count(*) FROM advisories WHERE source='jvn' AND cve_id='CVE-2026-137157'`); n == 0 {
		t.Error("JVN item not linked to its CVE")
	}
}

func TestEPSSHistoryAndNVDHistory(t *testing.T) {
	st := setup(t, "CVE-2024-3400")
	r := &sourcetest.Router{Bodies: map[string]string{
		"https://e.invalid/2026-12-10.gz": fixture(t, "epss_2026-12-10.csv.gz"),
	}}
	h := &epss.History{Store: st, Client: client(r), URLPattern: "https://e.invalid/%s.gz", Days: 9, Now: clock}
	if err := h.Fetch(context.Background(), time.Time{}); err == nil {
		t.Fatal("missing days should fail the run (404)")
	}
	// Days whose file exists are imported once; the run that hit 404 stopped early.
	h.Days = 9
	r.Bodies = map[string]string{}
	for d := 10; d <= 18; d++ {
		r.Bodies["https://e.invalid/2026-12-"+itoa(d)+".gz"] = fixture(t, "epss_2026-12-10.csv.gz")
	}
	run(t, h)
	if n := count(t, st, `SELECT count(*) FROM epss WHERE cve_id='CVE-2024-3400'`); n != 9 {
		t.Errorf("epss history rows %d", n)
	}
	if n := count(t, st, `SELECT count(*) FROM touched_cves`); n != 0 {
		t.Error("history import must not touch CVEs")
	}

	r2 := &sourcetest.Router{Bodies: map[string]string{}}
	nv := &nvd.Source{Store: st, Client: client(r2), Now: clock, Wait: func(context.Context, time.Duration) error { return nil }}
	hist := &nvd.History{NVD: nv, BaseURL: "https://n.invalid/h"}
	r2.Bodies["https://n.invalid/h?changeEndDate=2026-12-19T20%3A00%3A00.000Z&changeStartDate=2026-12-18T20%3A00%3A00.000Z&resultsPerPage=5000&startIndex=0"] = fixture(t, "nvdhistory.json")
	run(t, hist)
	entries, err := nvd.ListHistory(context.Background(), st, "CVE-2024-3400")
	if err != nil || len(entries) != 2 || entries[0].EventName == "" {
		t.Fatalf("history: %v %+v (seen %v)", err, entries, r2.Seen)
	}
}

func itoa(n int) string { return string(rune('0'+n/10)) + string(rune('0'+n%10)) }

func TestOSVBackfillFromZip(t *testing.T) {
	st := setup(t, "CVE-2026-1111")
	ctx := context.Background()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range map[string]string{
		"GHSA-aaaa-bbbb-cccc.json": `{"id":"GHSA-aaaa-bbbb-cccc","aliases":["CVE-2026-1111"],"affected":[{"package":{"ecosystem":"npm","name":"left-pad"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.3.1"}]}]}]}`,
		"GHSA-zzzz-zzzz-zzzz.json": `{"id":"GHSA-zzzz-zzzz-zzzz","aliases":["CVE-2026-9999"],"affected":[]}`,
		"MAL-2026-1.json":          `{"id":"MAL-2026-1","aliases":["CVE-2026-1111"]}`,
		"broken.json":              `{`,
	} {
		w, _ := zw.Create(name)
		w.Write([]byte(body))
	}
	zw.Close()
	r := &sourcetest.Router{Bodies: map[string]string{"https://osv.test/npm/all.zip": buf.String()}}
	src := &osv.Source{Store: st, Base: "https://osv.test", Client: client(r)}
	n, err := src.Backfill(ctx, []string{"npm"}, t.Logf)
	if err != nil || n != 1 {
		t.Fatalf("backfill %d %v", n, err)
	}
	aff, _ := st.ListAffected(ctx, "CVE-2026-1111")
	adv, _ := st.ListAdvisories(ctx, "CVE-2026-1111")
	if len(aff) != 1 || aff[0].Package != "left-pad" || aff[0].Fixed != "1.3.1" || len(adv) != 1 || adv[0].Source != "ghsa" {
		t.Fatalf("affected %+v advisories %+v", aff, adv)
	}
}

func TestCVEOrgBackfillsCNAVendorsBesideNVD(t *testing.T) {
	// CVE-2024-3400 is known from NVD (description, no CPE vendors yet);
	// CVE-2024-0002 has no CVE.org record at all.
	st := setup(t, "CVE-2024-3400", "CVE-2024-0002")
	ctx := context.Background()
	r := &sourcetest.Router{Bodies: map[string]string{
		"https://d.invalid/delta.json": "[]",
		"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/3xxx/CVE-2024-3400.json": fixture(t, "CVE-2024-3400.json"),
	}}
	s := &cveorg.Source{Store: st, Client: client(r), DeltaURL: "https://d.invalid/delta.json", BackfillLimit: -1}
	run(t, s)
	if _, err := st.RescoreAll(ctx, 100, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	c, err := st.GetCVE(ctx, "CVE-2024-3400")
	if err != nil {
		t.Fatal(err)
	}
	if c.Description != "nvd description" || len(c.Vendors) != 0 {
		t.Fatalf("NVD fields changed: %+v", c)
	}
	if len(c.CNAVendors) != 1 || c.CNAVendors[0] != "palo_alto_networks" || len(c.CNAProducts) != 3 {
		t.Fatalf("CNA affected = %v %v", c.CNAVendors, c.CNAProducts)
	}
	// The CPE-style slug finds the CNA's spelling in search and lists.
	items, total, err := st.ListHighRisk(ctx, store.ListFilter{All: true, Query: "vendor:paloaltonetworks product:pan-os"}, 1, 50)
	if err != nil || total != 1 || items[0].ID != "CVE-2024-3400" {
		t.Fatalf("search by slug: total=%d err=%v", total, err)
	}
	if n := count(t, st, `SELECT count(*) FROM cves WHERE cna_checked IS NULL`); n != 0 {
		t.Errorf("%d CVEs left unchecked; a missing record must be marked read", n)
	}
	// A second run reads nothing again.
	before := len(r.Seen)
	run(t, s)
	if got := len(r.Seen) - before; got != 1 {
		t.Errorf("second run made %d requests, want only the delta log", got)
	}
}

func TestCIRCLCatalogs(t *testing.T) {
	st := setup(t)
	const enisa, own = "cce329bf-df49-4c6e-a027-80be2e6483bd", "1a89b78e-f703-45f3-bb86-59eb712668bd"
	u := func(origin string) string {
		return "https://circl.invalid/api/kev/?page=1&per_page=1000&vulnerability_lookup_origin=" + origin
	}
	e := func(origin, id, alt, reason, evidence string) string {
		return `{"uuid":"u-` + id + `","vulnerability":{"vulnId":"` + id + `","altId":["` + alt + `"]},"gcve":{"origin_uuid":"` + origin + `"},"status":{"exploited":true,"status_reason":"` + reason + `"},"timestamps":{"asserted_at":"2026-11-24T00:00:00+00:00"},"evidence":[` + evidence + `]}`
	}
	list := func(count string, entries ...string) string {
		return `{"metadata":{"count":` + count + `},"data":[` + strings.Join(entries, ",") + `]}`
	}
	esx := e(enisa, "CVE-2026-123910", "[]", "confirmed", `{"type":"csirt_report"}`)
	ownList := list("3", e(own, "GCVE-1-2026-0020", "CVE-2023-28771", "confirmed", ""), e(own, "GCVE-1-2026-20026", "", "confirmed", ""), e(own, "CVE-2026-0003", "", "suspected", ""))
	r := &sourcetest.Router{Bodies: map[string]string{
		u(enisa): list("2", esx, e(enisa, "CVE-2026-0002", "", "confirmed", "")), u(own): ownList,
	}}
	s := &circl.Source{Store: st, Client: client(r), Base: "https://circl.invalid", Now: clock}
	run(t, s)
	got := func() string {
		var v string
		if err := st.DB.QueryRow(`SELECT COALESCE(group_concat(x,' '),'') FROM (SELECT source||':'||cve_id AS x FROM signals WHERE kind='itw' ORDER BY x)`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	all := "circl:CVE-2023-28771 enisa:CVE-2026-0002 enisa:CVE-2026-123910"
	if got() != all {
		t.Fatalf("signals %q", got())
	}
	var value, link string
	st.DB.QueryRow(`SELECT value,url FROM signals WHERE cve_id='CVE-2026-123910'`).Scan(&value, &link)
	if value != "Confirmed exploited 2026-11-24 (CSIRT report)" || link != "https://circl.invalid/known-exploited-vulnerabilities-catalog/u-CVE-2026-123910" {
		t.Errorf("value %q url %q", value, link)
	}
	// An incomplete, empty or unfiltered answer fails and removes nothing.
	for name, body := range map[string]string{"short": list("2", esx), "empty": list("0"), "unfiltered": list("1", e("other", "CVE-2026-0009", "", "confirmed", ""))} {
		r.Bodies[u(enisa)] = body
		r.Bodies["https://circl.invalid/api/kev/?page=2&per_page=1000&vulnerability_lookup_origin="+enisa] = list("2")
		if err := s.Fetch(context.Background(), time.Time{}); err == nil {
			t.Errorf("%s answer accepted", name)
		}
		if got() != all {
			t.Fatalf("%s answer changed signals: %q", name, got())
		}
	}
	// A withdrawn entry loses its signal.
	r.Bodies[u(enisa)] = list("1", esx)
	run(t, s)
	if got() != "circl:CVE-2023-28771 enisa:CVE-2026-123910" {
		t.Errorf("after withdrawal %q", got())
	}
}

// A recent GitHub advisory brings in a CVE nobody has reported yet; an old or
// withdrawn one does not. The official record then replaces title and date.
func TestOSVTracksCVEsOfRecentGitHubAdvisories(t *testing.T) {
	st := setup(t)
	rec := func(id, cve, published, extra string) string {
		return `{"id":"` + id + `","aliases":["` + cve + `"],"summary":"Docker fallback","published":"` + published + `",` + extra + `"database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"Go","name":"github.com/moby/moby"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"29.1.0"}]}]}]}`
	}
	r := &sourcetest.Router{Bodies: map[string]string{
		"https://osv.invalid/modified_id.csv":   "2026-12-19T16:00:04Z,Go/GHSA-new\n2026-12-19T16:00:03Z,Go/GHSA-old\n2026-12-19T16:00:02Z,Go/GHSA-gone\n2026-12-19T16:00:01Z,Go/GO-2026-1\n",
		"https://osv.invalid/Go/GHSA-new.json":  rec("GHSA-new", "CVE-2026-92543", "2026-12-18T22:36:26Z", ""),
		"https://osv.invalid/Go/GHSA-old.json":  rec("GHSA-old", "CVE-2025-0001", "2026-10-01T00:00:00Z", ""),
		"https://osv.invalid/Go/GHSA-gone.json": rec("GHSA-gone", "CVE-2026-0002", "2026-12-18T00:00:00Z", `"withdrawn":"2026-12-19T00:00:00Z",`),
		"https://osv.invalid/Go/GO-2026-1.json": strings.Replace(rec("GO-2026-1", "CVE-2026-92543", "2026-12-18T00:00:00Z", ""), "29.1.0", "29.1.1", 1),
	}}
	run(t, &osv.Source{Store: st, Client: client(r), Base: "https://osv.invalid", Ecosystems: []string{"Go"}, Now: clock})
	if n := count(t, st, `SELECT count(*) FROM cves`); n != 1 {
		t.Fatalf("%d CVEs, want only CVE-2026-92543", n)
	}
	if n := count(t, st, `SELECT count(*) FROM cves WHERE id='CVE-2026-92543' AND title='Docker fallback' AND published='2026-12-18T22:36:26.000' AND needs_nvd=1 AND cvss_score IS NULL`); n != 1 {
		t.Error("provisional record is wrong")
	}
	if n := count(t, st, `SELECT count(DISTINCT record_id) FROM affected WHERE cve_id='CVE-2026-92543' `); n != 2 {
		t.Errorf("package data from %d records, want 2", n)
	}
	if n := count(t, st, `SELECT count(*) FROM advisories WHERE source='ghsa' AND status='high severity' AND title='Docker fallback'`); n != 1 {
		t.Errorf("ghsa advisories %d", n)
	}
	if _, err := st.FillFromCNA(context.Background(), store.CVE{ID: "CVE-2026-92543", Title: "Official", Description: "d", Published: "2026-10-07T16:44:00.000"}); err != nil {
		t.Fatal(err)
	}
	c, err := st.GetCVE(context.Background(), "CVE-2026-92543")
	if err != nil || c.Title != "Official" || !strings.HasPrefix(c.Published, "2026-10-07") {
		t.Errorf("official record did not replace the provisional one: %+v %v", c, err)
	}
}
