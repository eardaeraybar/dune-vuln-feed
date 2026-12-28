package account

import (
	"testing"

	"dune/internal/db"
)

// The shared alerts and inventory stay with an admin through every change of
// who the admins are, and every session points at that admin.
func TestSharedRowsFollowTheAdmins(t *testing.T) {
	d, err := db.Open(t.TempDir() + "/o.db")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s, ctx := Store{DB: d}, t.Context()
	ids := map[string]int64{}
	for _, u := range []struct{ name, role string }{{"viewer", "user"}, {"ann", "admin"}, {"ben", "admin"}} {
		if _, err := s.CreateUser(ctx, u.name, u.role); err != nil {
			t.Fatal(err)
		}
		var id int64
		d.QueryRow(`SELECT id FROM users WHERE username=?`, u.name).Scan(&id)
		ids[u.name] = id
	}
	tok, err := s.CreateSession(ctx, ids["viewer"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateSubscription(ctx, Subscription{UserID: ids["ann"], Name: "a", Channel: "slack", Target: "https://x", Frequency: "instant"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ann", "ben"} { // ben has the same item: no conflict
		if _, err := d.Exec(`INSERT INTO inventory(user_id,kind,ecosystem,vendor,name,version,source,created_at) VALUES(?,'package','npm','','tar','','x','2026-01-01T00:00:00Z')`, ids[name]); err != nil {
			t.Fatal(err)
		}
	}
	check := func(step, want string, viewerEdits bool) {
		t.Helper()
		v, err := s.GetSession(ctx, tok)
		if err != nil || v.Owner != ids[want] || v.CanEdit() != viewerEdits {
			t.Fatalf("%s: owner %d (want %s=%d), edit %v, %v", step, v.Owner, want, ids[want], v.CanEdit(), err)
		}
		var subs, items int
		d.QueryRow(`SELECT (SELECT count(*) FROM subscriptions WHERE user_id=?),(SELECT count(*) FROM inventory WHERE user_id=?)`, v.Owner, v.Owner).Scan(&subs, &items)
		if subs != 1 || items != 1 {
			t.Fatalf("%s: owner has %d alerts, %d items", step, subs, items)
		}
	}
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check("start", "ann", false)
	ok(s.SetDisabled(ctx, "ann", true))
	check("ann disabled", "ben", false)
	ok(s.SetDisabled(ctx, "ann", false))
	check("ann enabled", "ann", false)
	ok(s.SetUserRole(ctx, "ann", "user"))
	check("ann demoted", "ben", false)
	ok(s.SetUserRole(ctx, "viewer", "admin")) // lower id than ben
	check("viewer promoted", "viewer", true)
	ok(s.SetUserRole(ctx, "viewer", "user"))
	check("viewer demoted", "ben", false)
	ok(s.SetUserRole(ctx, "ann", "admin"))
	check("ann admin again", "ann", false)
	n, err := s.DeleteUser(ctx, "ann")
	if err != nil || n != 0 {
		t.Fatalf("delete ann: %d, %v", n, err)
	}
	check("ann deleted", "ben", false)
	if _, err := s.DeleteUser(ctx, "ben"); err != ErrLastAdmin {
		t.Fatalf("last admin: %v", err)
	}
	if err := s.SetUserRole(ctx, "ghost", "admin"); err != ErrNotFound {
		t.Fatalf("ghost: %v", err)
	}
}
