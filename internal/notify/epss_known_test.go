package notify

import (
	"testing"

	"dune/internal/account"
)

// An EPSS jump is not sent for a CVE already known to be exploited (in KEV or
// with an in-the-wild report); its other events, and jumps of other CVEs, are.
func TestEPSSJumpSkippedWhenKnownExploited(t *testing.T) {
	f := newFixture(t)
	for _, q := range []string{
		`INSERT INTO cves(id,title,description) VALUES('CVE-2026-5','Reported exploited','desc')`,
		`INSERT INTO signals(cve_id,source,kind,value,url,first_seen,updated_at) VALUES('CVE-2026-5','vulnrichment','itw','SSVC Exploitation: active','','2026-12-19','2026-12-19')`,
		`INSERT INTO signals(cve_id,source,kind,value,url,first_seen,updated_at) VALUES('CVE-2026-2','nuclei','nuclei','template','','2026-12-19','2026-12-19')`,
	} {
		if _, err := f.n.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	f.sub(t, account.Subscription{Name: "risk", Channel: "slack", Frequency: "instant", Filters: account.Filters{EventTypes: []string{"epss_jump", "patch_available"}}})
	f.event(t, "CVE-2026-1", "epss_jump") // in KEV
	f.event(t, "CVE-2026-5", "epss_jump") // itw signal only
	f.event(t, "CVE-2026-2", "epss_jump") // not known exploited
	f.event(t, "CVE-2026-1", "patch_available")
	if _, err := f.n.MatchNew(t.Context()); err != nil {
		t.Fatal(err)
	}
	rows, err := f.n.DB.Query(`SELECT e.cve_id||' '||e.type FROM deliveries d JOIN events e ON e.id=d.event_id ORDER BY e.id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		got = append(got, s)
	}
	if len(got) != 2 || got[0] != "CVE-2026-2 epss_jump" || got[1] != "CVE-2026-1 patch_available" {
		t.Fatalf("deliveries = %q", got)
	}
}
