package notify

import (
	"fmt"
	"strings"
	"testing"

	"dune/internal/account"
)

func (f *fixture) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := f.n.DB.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f *fixture) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := f.n.DB.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
}

// An unscored CVE waits for its CVSS instead of being dropped by min_cvss.
func TestHeldUntilCVSSArrives(t *testing.T) {
	f := newFixture(t)
	f.exec(t, `INSERT INTO cves(id,title,description,vendors) VALUES('CVE-2026-5','Fresh bug','desc','["acme"]')`)
	f.sub(t, account.Subscription{Name: "acme 7+", Channel: "slack", Frequency: "instant", Filters: account.Filters{Vendors: []string{"acme"}, MinCVSS: 7, EventTypes: []string{"new_cve"}}})
	f.event(t, "CVE-2026-5", "new_cve")
	if n, err := f.n.MatchNew(t.Context()); err != nil || n != 0 {
		t.Fatalf("match: %d %v", n, err)
	}
	if h := f.count(t, `SELECT count(*) FROM held_matches`); h != 1 {
		t.Fatalf("held = %d, want 1", h)
	}
	if n, err := f.n.ReleaseHeld(t.Context()); err != nil || n != 0 || f.count(t, `SELECT count(*) FROM held_matches`) != 1 {
		t.Fatalf("still unscored: released %d %v", n, err)
	}
	f.exec(t, `UPDATE cves SET cvss_score=8.1 WHERE id='CVE-2026-5'`)
	if n, err := f.n.ReleaseHeld(t.Context()); err != nil || n != 1 {
		t.Fatalf("release: %d %v", n, err)
	}
	if h := f.count(t, `SELECT count(*) FROM held_matches`); h != 0 {
		t.Fatalf("held left: %d", h)
	}
	if sent, err := f.n.SendDue(t.Context()); err != nil || sent != 1 || !strings.Contains(f.texts()[0], "CVE-2026-5") {
		t.Fatalf("send: %d %v %q", sent, err, f.texts())
	}
}

func TestHeldDroppedWhenScoreTooLowOrExpired(t *testing.T) {
	f := newFixture(t)
	f.exec(t, `INSERT INTO cves(id,title,description,vendors) VALUES('CVE-2026-5','Low bug','desc','["acme"]'),('CVE-2026-6','Never scored','desc','["acme"]')`)
	f.sub(t, account.Subscription{Name: "7+", Channel: "slack", Frequency: "instant", Filters: account.Filters{MinCVSS: 7}})
	f.event(t, "CVE-2026-5", "poc_published")
	f.event(t, "CVE-2026-6", "poc_published")
	if _, err := f.n.MatchNew(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `UPDATE cves SET cvss_score=5.0 WHERE id='CVE-2026-5'`)
	if n, err := f.n.ReleaseHeld(t.Context()); err != nil || n != 0 {
		t.Fatalf("release: %d %v", n, err)
	}
	if h := f.count(t, `SELECT count(*) FROM held_matches WHERE cve_id='CVE-2026-5'`); h != 0 {
		t.Fatal("a score below the minimum must drop the held match")
	}
	f.now = f.now.AddDate(0, 0, HoldDays+1)
	if _, err := f.n.ReleaseHeld(t.Context()); err != nil {
		t.Fatal(err)
	}
	if h := f.count(t, `SELECT count(*) FROM held_matches`); h != 0 {
		t.Fatalf("expired match kept: %d", h)
	}
	if f.count(t, `SELECT count(*) FROM deliveries`) != 0 {
		t.Fatal("nothing should have been delivered")
	}
}

// Only a missing score holds a match: another failing filter drops it.
func TestNotHeldWhenOtherFilterFails(t *testing.T) {
	f := newFixture(t)
	f.exec(t, `INSERT INTO cves(id,title,description,vendors) VALUES('CVE-2026-5','Fresh bug','desc','["other"]')`)
	f.sub(t, account.Subscription{Name: "acme 7+", Channel: "slack", Frequency: "instant", Filters: account.Filters{Vendors: []string{"acme"}, MinCVSS: 7}})
	f.event(t, "CVE-2026-5", "poc_published")
	if _, err := f.n.MatchNew(t.Context()); err != nil {
		t.Fatal(err)
	}
	if h := f.count(t, `SELECT count(*) FROM held_matches`); h != 0 {
		t.Fatalf("held = %d, want 0", h)
	}
}

// Held rows past the first page are still checked: with a page of 2, a CVE
// whose match is the fifth held row is released, and the four still waiting
// stay held.
func TestReleaseHeldReadsEveryPage(t *testing.T) {
	old := heldPage
	heldPage = 2
	t.Cleanup(func() { heldPage = old })
	f := newFixture(t)
	f.sub(t, account.Subscription{Name: "7+", Channel: "slack", Frequency: "instant", Filters: account.Filters{MinCVSS: 7}})
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("CVE-2026-%d", 10+i)
		f.exec(t, `INSERT INTO cves(id,title,description) VALUES(?,'bug','desc')`, id)
		f.event(t, id, "poc_published")
	}
	if _, err := f.n.MatchNew(t.Context()); err != nil {
		t.Fatal(err)
	}
	if h := f.count(t, `SELECT count(*) FROM held_matches`); h != 5 {
		t.Fatalf("held = %d, want 5", h)
	}
	f.exec(t, `UPDATE cves SET cvss_score=9.0 WHERE id='CVE-2026-15'`)
	if n, err := f.n.ReleaseHeld(t.Context()); err != nil || n != 1 {
		t.Fatalf("release: %d %v", n, err)
	}
	if h := f.count(t, `SELECT count(*) FROM held_matches`); h != 4 {
		t.Fatalf("held left %d, want 4", h)
	}
}
