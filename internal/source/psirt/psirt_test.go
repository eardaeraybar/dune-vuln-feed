package psirt_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dune/internal/db"
	"dune/internal/source"
	"dune/internal/source/psirt"
	"dune/internal/source/sourcetest"
	"dune/internal/store"
)

const (
	panFeed      = "https://f.invalid/pan.xml"
	fortinetFeed = "https://f.invalid/fortinet.xml"
	fortinetCSAF = "https://filestore.fortinet.com/fortiguard/psirt/csaf_path-confusion-vulnerability-in-gui_fg-ir-26-280.json"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "psirt", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func setup(t *testing.T, known ...string) store.Store {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "psirt.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st := store.Store{DB: d}
	for _, id := range known {
		if _, err := st.UpsertCVE(context.Background(), store.CVE{ID: id, Title: id, Description: "nvd"}); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func router(t *testing.T) *sourcetest.Router {
	return &sourcetest.Router{Bodies: map[string]string{
		panFeed:      fixture(t, "pan.xml"),
		fortinetFeed: fixture(t, "fortinet.xml"),
		"https://security.paloaltonetworks.com/json/CVE-2026-0400": fixture(t, "pan_CVE-2026-0400.json"),
		"https://security.paloaltonetworks.com/json/CVE-2026-0401": fixture(t, "pan_CVE-2026-0401.json"),
		fortinetCSAF: fixture(t, "fortinet_csaf.json"),
	}}
}

func newSource(st store.Store, r *sourcetest.Router, now *time.Time) *psirt.Source {
	return &psirt.Source{
		Store:  st,
		Client: &source.HTTPClient{Client: sourcetest.Client(r), Retries: -1},
		Feeds:  []psirt.Feed{{Name: "pan", URL: panFeed}, {Name: "fortinet", URL: fortinetFeed}},
		Now:    func() time.Time { return *now },
	}
}

func count(t *testing.T, st store.Store, q string, args ...any) int {
	t.Helper()
	var n int
	if err := st.DB.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

func fetch(t *testing.T, s *psirt.Source) {
	t.Helper()
	if err := s.Fetch(context.Background(), time.Time{}); err != nil {
		t.Fatalf("psirt: %v", err)
	}
}

func TestPSIRTFeedsAdvisoriesSignalsAndStubs(t *testing.T) {
	// CVE-2026-0401 is known and not exploited; CVE-2026-0400 (PAN) and
	// CVE-2026-142383 (Fortinet, only in CSAF) are unknown and exploited;
	// CVE-2026-123158 is unknown and not exploited.
	st := setup(t, "CVE-2026-0401")
	r := router(t)
	now := time.Date(2026, 12, 19, 20, 0, 0, 0, time.UTC)
	s := newSource(st, r, &now)
	fetch(t, s)

	if n := count(t, st, `SELECT count(*) FROM news_items WHERE source='pan'`); n != 3 {
		t.Errorf("pan items %d, want 3 (javascript: link dropped)", n)
	}
	if n := count(t, st, `SELECT count(*) FROM news_items WHERE source='fortinet'`); n != 3 {
		t.Errorf("fortinet items %d", n)
	}
	var ids, exploited string
	if err := st.DB.QueryRow(`SELECT cve_ids,exploited FROM news_items WHERE source='fortinet' AND item_id='FG-IR-26-280'`).Scan(&ids, &exploited); err != nil {
		t.Fatal(err)
	}
	if ids != `["CVE-2026-142383"]` || !strings.Contains(exploited, "under active exploitation") {
		t.Errorf("fortinet item cves=%s exploited=%q", ids, exploited)
	}
	// Exploited CVEs unknown to every other source get a stub for NVD to fill.
	for _, id := range []string{"CVE-2026-0400", "CVE-2026-142383"} {
		if n := count(t, st, `SELECT count(*) FROM cves WHERE id=? AND needs_nvd=1`, id); n != 1 {
			t.Errorf("%s: no stub", id)
		}
	}
	if n := count(t, st, `SELECT count(*) FROM signals WHERE kind='itw' AND ((source='pan' AND cve_id='CVE-2026-0400') OR (source='fortinet' AND cve_id='CVE-2026-142383'))`); n != 2 {
		t.Errorf("itw signals %d", n)
	}
	// Not exploited: advisory only, no signal; unknown and not exploited: no stub.
	if n := count(t, st, `SELECT count(*) FROM advisories WHERE source='pan' AND cve_id='CVE-2026-0401' AND advisory_id='CVE-2026-0401'`); n != 1 {
		t.Errorf("pan advisory %d", n)
	}
	if n := count(t, st, `SELECT count(*) FROM signals WHERE cve_id='CVE-2026-0401'`); n != 0 {
		t.Errorf("non-exploited CVE got %d signals", n)
	}
	if n := count(t, st, `SELECT count(*) FROM cves WHERE id='CVE-2026-123158'`); n != 0 {
		t.Error("non-exploited unknown CVE must not be stubbed")
	}
	// The off-site CSAF link is never fetched.
	for _, u := range r.Seen {
		if strings.Contains(u, "169.254.169.254") {
			t.Fatalf("fetched off-site detail URL %s", u)
		}
	}

	// Second run an hour later: no detail refetch, nothing new.
	seen := len(r.Seen)
	now = now.Add(time.Hour)
	fetch(t, s)
	if extra := r.Seen[seen:]; len(extra) != 2 {
		t.Errorf("second run requests %v, want the two feeds only", extra)
	}
	if n := count(t, st, `SELECT count(*) FROM signals WHERE kind='itw'`); n != 2 {
		t.Errorf("itw signals after rerun %d", n)
	}

	// A CVE that another source creates later is linked on the next run.
	if _, err := st.UpsertCVE(context.Background(), store.CVE{ID: "CVE-2026-123158", Title: "x", Description: "nvd"}); err != nil {
		t.Fatal(err)
	}
	fetch(t, s)
	if n := count(t, st, `SELECT count(*) FROM advisories WHERE source='fortinet' AND cve_id='CVE-2026-123158'`); n != 1 {
		t.Error("late CVE not linked")
	}

	// After recheckEvery the PAN record is read again; a withdrawn
	// exploitation statement removes the signal.
	r.Bodies["https://security.paloaltonetworks.com/json/CVE-2026-0400"] = fixture(t, "pan_CVE-2026-0401.json")
	now = now.Add(7 * time.Hour)
	fetch(t, s)
	if n := count(t, st, `SELECT count(*) FROM signals WHERE source='pan' AND cve_id='CVE-2026-0400'`); n != 0 {
		t.Error("withdrawn PAN statement kept its signal")
	}
}

func TestPSIRTDetailFailureIsPartial(t *testing.T) {
	st := setup(t)
	r := router(t)
	delete(r.Bodies, fortinetFeed)
	now := time.Date(2026, 12, 19, 20, 0, 0, 0, time.UTC)
	err := newSource(st, r, &now).Fetch(context.Background(), time.Time{})
	if err == nil || !strings.Contains(err.Error(), "fortinet") {
		t.Fatalf("err = %v", err)
	}
	if n := count(t, st, `SELECT count(*) FROM news_items WHERE source='pan'`); n != 3 {
		t.Errorf("one failing feed stopped the other: %d pan items", n)
	}
	if n := count(t, st, `SELECT count(*) FROM source_runs WHERE source='psirt' AND status='partial'`); n != 1 {
		t.Errorf("run not recorded as partial")
	}
}

func TestStatement(t *testing.T) {
	cases := map[string]bool{
		"Palo Alto Networks is aware of malicious exploitation of this issue.":                     true,
		"Palo Alto Networks is not aware of any malicious exploitation of this issue.":             false,
		"Fortinet has observed this to be exploited in the wild.":                                  true,
		"Fortinet is not aware of any instance of this vulnerability being exploited in the wild.": false,
		"This vulnerability is currently under active exploitation with the following IoCs.":       true,
		"Proof of concepts for this vulnerability have been publicly disclosed by third parties.":  false,
		"There is no evidence of active exploitation.":                                             false,
		"": false,
	}
	if got := psirt.Statement("CVSSv3 Score: 9.8 A path traversal may allow bypass.This vulnerability is currently under active exploitation with the following indicators of compromise: IP:1.2.3.4"); got != "This vulnerability is currently under active exploitation" {
		t.Errorf("glued sentences: %q", got)
	}
	for in, want := range cases {
		if got := psirt.Statement(in) != ""; got != want {
			t.Errorf("Statement(%q) = %v, want %v", in, got, want)
		}
	}
}

// Cisco's feed omits the exploitation statement; it is read from the
// advisory's CSAF "Exploitation and Public Announcements" note.
func TestCiscoExploitationFromCSAF(t *testing.T) {
	st := setup(t, "CVE-2026-0511")
	const (
		feed    = "https://f.invalid/cisco.xml"
		csafURL = "https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory/"
		hot     = "cisco-sa-asa-webvpn-rce-Ab12Cd34"
		quiet   = "cisco-sa-lib-dec-2026-Xy98Zw76"
	)
	r := &sourcetest.Router{Bodies: map[string]string{
		feed:                                     fixture(t, "cisco.xml"),
		csafURL + hot + "/csaf/" + hot + ".json": fixture(t, "cisco_exploited_csaf.json"),
		csafURL + quiet + "/csaf/" + quiet + ".json": fixture(t, "cisco_quiet_csaf.json"),
	}}
	now := time.Date(2026, 12, 19, 20, 0, 0, 0, time.UTC)
	s := newSource(st, r, &now)
	s.Feeds = []psirt.Feed{{Name: "cisco", URL: feed}}
	fetch(t, s)

	var link, exploited string
	if err := st.DB.QueryRow(`SELECT url,exploited FROM news_items WHERE source='cisco' AND item_id=?`, hot).Scan(&link, &exploited); err != nil {
		t.Fatal(err)
	}
	if link != "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/"+hot {
		t.Errorf("tracking parameters kept: %s", link)
	}
	if !strings.Contains(exploited, "attempted exploitation") {
		t.Errorf("exploited=%q", exploited)
	}
	// The exploited CVE is only in the CSAF and unknown elsewhere: stub + signal.
	if n := count(t, st, `SELECT count(*) FROM cves WHERE id='CVE-2026-0510' AND needs_nvd=1`); n != 1 {
		t.Error("exploited Cisco CVE not stubbed")
	}
	if n := count(t, st, `SELECT count(*) FROM signals WHERE source='cisco' AND kind='itw' AND cve_id='CVE-2026-0510'`); n != 1 {
		t.Error("no cisco itw signal")
	}
	// "aware that proof-of-concept exploit code is available" and "not aware
	// of any malicious use" are not exploitation in the wild.
	if n := count(t, st, `SELECT count(*) FROM signals WHERE cve_id IN ('CVE-2026-0511','CVE-2026-0512')`); n != 0 {
		t.Errorf("quiet advisory produced %d signals", n)
	}
	if n := count(t, st, `SELECT count(*) FROM advisories WHERE source='cisco' AND cve_id='CVE-2026-0511' AND advisory_id=?`, quiet); n != 1 {
		t.Error("known CVE not linked to the Cisco advisory")
	}
	if n := count(t, st, `SELECT count(*) FROM cves WHERE id='CVE-2026-0512'`); n != 0 {
		t.Error("non-exploited unknown CVE must not be stubbed")
	}
}
