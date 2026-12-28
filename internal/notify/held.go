package notify

import (
	"context"
	"time"

	"dune/internal/account"
	"dune/internal/inventory"
)

// HoldDays is how long a match waits for a CVSS score before it is dropped.
const HoldDays = 14

// waitsForCVSS reports whether an event fails the filter only because the CVE
// has no CVSS score yet while the alert asks for a minimum. Such a match is
// held and checked again once the score arrives (ReleaseHeld).
func waitsForCVSS(f account.Filters, eventType string, c Facts, inv *inventory.Set) bool {
	if f.MinCVSS <= 0 || c.CVSS != nil {
		return false
	}
	g := f
	g.MinCVSS = 0
	return Match(g, eventType, c, inv)
}

// ReleaseHeld re-checks held matches: a CVE that now has a score is delivered
// if it passes the alert's filter, and dropped if not. Matches older than
// HoldDays, or that no longer wait for a score, are dropped.
//
// Held rows are read in pages of heldPage, so every row is checked on every
// call however many are waiting.
func (n Notifier) ReleaseHeld(ctx context.Context) (released int, err error) {
	subs, err := n.Accounts.ActiveSubscriptions(ctx)
	if err != nil {
		return 0, err
	}
	byID := map[int64]account.Subscription{}
	for _, s := range subs {
		byID[s.ID] = s
	}
	sets, err := n.inventories(ctx, subs)
	if err != nil {
		return 0, err
	}
	now := n.now()
	cache := map[string]Facts{}
	var afterEvent, afterSub int64
	for {
		k, last, more, err := n.releasePage(ctx, byID, sets, cache, now, afterEvent, afterSub)
		released += k
		if err != nil || !more {
			return released, err
		}
		afterEvent, afterSub = last[0], last[1]
	}
}

// heldPage is how many held rows ReleaseHeld reads at a time.
var heldPage = 5000

// releasePage handles the held rows after (afterEvent, afterSub) in
// (event_id, subscription_id) order. It returns the last key read and whether
// a full page was read (more rows may follow).
func (n Notifier) releasePage(ctx context.Context, byID map[int64]account.Subscription, sets map[int64]*inventory.Set, cache map[string]Facts, now time.Time, afterEvent, afterSub int64) (released int, last [2]int64, more bool, err error) {
	type heldRow struct {
		sub, event          int64
		cve, typ, createdAt string
	}
	rows, err := n.DB.QueryContext(ctx, `SELECT h.subscription_id,h.event_id,h.cve_id,e.type,h.created_at FROM held_matches h JOIN events e ON e.id=h.event_id
		WHERE h.event_id>? OR (h.event_id=? AND h.subscription_id>?) ORDER BY h.event_id,h.subscription_id LIMIT ?`, afterEvent, afterEvent, afterSub, heldPage)
	if err != nil {
		return 0, last, false, err
	}
	var held []heldRow
	for rows.Next() {
		var h heldRow
		if err = rows.Scan(&h.sub, &h.event, &h.cve, &h.typ, &h.createdAt); err != nil {
			rows.Close()
			return 0, last, false, err
		}
		held = append(held, h)
	}
	rows.Close()
	if err = rows.Err(); err != nil || len(held) == 0 {
		return 0, last, false, err
	}
	last = [2]int64{held[len(held)-1].event, held[len(held)-1].sub}
	more = len(held) == heldPage
	expired := ts(now.AddDate(0, 0, -HoldDays))
	type action struct {
		h       heldRow
		deliver bool
		next    string
	}
	var acts []action
	for _, h := range held {
		old := before(h.createdAt, expired)
		s, active := byID[h.sub]
		if !active {
			if old {
				acts = append(acts, action{h: h})
			}
			continue // a paused alert keeps its held matches until they expire
		}
		f, ok := cache[h.cve]
		if !ok {
			if f, err = n.facts(ctx, h.cve); err != nil {
				f = Facts{CVEID: h.cve}
			}
			cache[h.cve] = f
		}
		switch {
		case Match(s.Filters, h.typ, f, sets[s.UserID]):
			acts = append(acts, action{h, true, ts(account.NextSend(s.Frequency, now))})
		case old || !waitsForCVSS(s.Filters, h.typ, f, sets[s.UserID]):
			acts = append(acts, action{h: h})
		}
	}
	if len(acts) == 0 {
		return 0, last, more, nil
	}
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, last, false, err
	}
	defer tx.Rollback()
	for _, a := range acts {
		if a.deliver {
			res, err := tx.ExecContext(ctx, `INSERT INTO deliveries(subscription_id,event_id,status,next_attempt_at,created_at) VALUES(?,?,'pending',?,?) ON CONFLICT(subscription_id,event_id) DO NOTHING`, a.h.sub, a.h.event, a.next, ts(now))
			if err != nil {
				return 0, last, false, err
			}
			if k, _ := res.RowsAffected(); k > 0 {
				released++
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM held_matches WHERE subscription_id=? AND event_id=?`, a.h.sub, a.h.event); err != nil {
			return 0, last, false, err
		}
	}
	return released, last, more, tx.Commit()
}
