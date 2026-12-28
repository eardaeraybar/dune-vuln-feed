package notify

import (
	"testing"
	"time"

	"dune/internal/account"
)

// Changing an alert's frequency moves its waiting deliveries to the new
// schedule, but not retries, other alerts' deliveries, or on other edits.
func TestFrequencyChangeReschedulesWaiting(t *testing.T) {
	f := newFixture(t)
	f.exec(t, `INSERT INTO cves(id,title,description,vendors) VALUES('CVE-2026-5','A','desc','["acme"]'),('CVE-2026-6','B','desc','["acme"]')`)
	daily := account.Subscription{Name: "daily", Channel: "slack", Frequency: "daily", Filters: account.Filters{Vendors: []string{"acme"}}}
	id, other := f.sub(t, daily), f.sub(t, daily)
	f.event(t, "CVE-2026-5", "poc_published")
	f.event(t, "CVE-2026-6", "poc_published")
	if n, err := f.n.MatchNew(t.Context()); err != nil || n != 4 {
		t.Fatalf("match: %d %v", n, err)
	}
	retry := ts(f.now.Add(time.Hour))
	f.exec(t, `UPDATE deliveries SET attempts=1,next_attempt_at=? WHERE subscription_id=? AND event_id=(SELECT id FROM events WHERE cve_id='CVE-2026-6')`, retry, id)
	accounts := f.n.Accounts
	accounts.Now = func() time.Time { return f.now }
	var userID int64
	if err := f.n.DB.QueryRow(`SELECT user_id FROM subscriptions WHERE id=?`, id).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	update := func(name, freq string) {
		t.Helper()
		s, err := accounts.GetSubscription(t.Context(), userID, id)
		if err != nil {
			t.Fatal(err)
		}
		s.Name, s.Frequency = name, freq
		if err := accounts.UpdateSubscription(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	}
	due := func(sub int64) int {
		return f.count(t, `SELECT count(*) FROM deliveries WHERE subscription_id=? AND next_attempt_at<=?`, sub, ts(f.now))
	}
	update("renamed", "daily")
	if due(id) != 0 {
		t.Fatal("a rename must not move deliveries")
	}
	update("renamed", "instant")
	if due(id) != 1 || due(other) != 0 {
		t.Fatalf("due: %d, other alert %d; want 1, 0", due(id), due(other))
	}
	if f.count(t, `SELECT count(*) FROM deliveries WHERE subscription_id=? AND attempts=1 AND next_attempt_at=?`, id, retry) != 1 {
		t.Fatal("a retry must keep its back-off time")
	}
	if sent, err := f.n.SendDue(t.Context()); err != nil || sent != 1 {
		t.Fatalf("send: %d %v", sent, err)
	}
}
