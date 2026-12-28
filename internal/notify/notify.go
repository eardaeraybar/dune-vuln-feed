// Package notify turns events into deliveries for matching subscriptions and
// sends them, instantly or as daily/weekly digests, to Slack, Teams or signed
// generic webhooks.
package notify

import (
	"context"
	"database/sql"
	"dune/internal/inventory"
	"dune/internal/score"
	"dune/internal/search"
	"dune/internal/store"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode"
	"unicode/utf8"

	"dune/internal/account"
)

const (
	MaxAttempts = 5
	cursorKey   = "notify_after_event"
)

// Facts are what a filter is evaluated against.
type Facts struct {
	CVEID, Title, Description string
	Vendors, Products         []string
	// Packages are the CVE's language-ecosystem packages (OSV/GHSA), one
	// entry per affected range.
	Packages     []inventory.Pkg
	CVSS         *float64
	EPSS         float64
	KEV, Exploit bool
	// Exploited is set when a source reports exploitation in the wild (an
	// "itw" signal), whether or not the CVE is in CISA KEV.
	Exploited bool
	// Malware is set for malicious-package records (MAL- ids), which have
	// none of the CVE facts above except a title.
	Malware []store.Malware
}

type Event struct {
	ID                     int64
	CVEID, Type, CreatedAt string
	Payload                json.RawMessage
}

func lowerAll(v []string) []string {
	out := make([]string, len(v))
	for i, s := range v {
		out[i] = strings.ToLower(strings.TrimSpace(s))
	}
	return out
}

// productMatch reports whether a product filter term names one of the CVE's
// products or packages. A package ("npm:tar" or bare "tar") must match
// exactly; a product also matches by its leading words, so "exchange" or
// "Microsoft Exchange" matches "exchange_server" (search.ProductKeys).
func productMatch(want []string, c Facts, keys map[string]bool) bool {
	names := append([]string(nil), c.Products...)
	for _, p := range c.Packages {
		names = append(names, p.Name, strings.ToLower(p.Ecosystem)+":"+p.Name)
	}
	if anyKey(want, names) {
		return true
	}
	for _, w := range want {
		if !strings.Contains(w, ":") {
			if k := search.NameKey(w); len(k) >= 2 && keys[k] {
				return true
			}
		}
	}
	return false
}

// anyKey compares vendor or product names by their separator-free key, so
// "paloaltonetworks" matches the CNA's "Palo Alto Networks".
func anyKey(want, have []string) bool {
	h := map[string]bool{}
	for _, x := range have {
		h[search.Key(x)] = true
	}
	for _, w := range want {
		if k := search.Key(w); k != "" && h[k] {
			return true
		}
	}
	return false
}

func anyEqual(want, have []string) bool {
	h := map[string]bool{}
	for _, x := range lowerAll(have) {
		h[x] = true
	}
	for _, w := range lowerAll(want) {
		if w != "" && h[w] {
			return true
		}
	}
	return false
}

// hasTerm reports whether text contains term as whole words, ignoring case:
// "HID:" is found in "Linux kernel: HID: wacom" but not in "intel-hid:".
func hasTerm(text, term string) bool {
	text, term = strings.ToLower(text), strings.ToLower(strings.TrimSpace(term))
	if term == "" {
		return false
	}
	word := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' }
	first, _ := utf8.DecodeRuneInString(term)
	last, _ := utf8.DecodeLastRuneInString(term)
	for from := 0; ; {
		i := strings.Index(text[from:], term)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(term)
		before, _ := utf8.DecodeLastRuneInString(text[:start])
		after, _ := utf8.DecodeRuneInString(text[end:])
		if (start == 0 || !word(first) || !word(before)) && (end == len(text) || !word(last) || !word(after)) {
			return true
		}
		from = end
	}
}

// Match applies a subscription filter: every set field must hold (AND); the
// terms inside one list are alternatives (OR). inv is the alert owner's
// inventory; an inventory alert with an empty inventory matches nothing.
func Match(f account.Filters, eventType string, c Facts, inv *inventory.Set) bool {
	if len(f.EventTypes) > 0 && !anyEqual(f.EventTypes, []string{eventType}) {
		return false
	}
	// "New CVE" is opt-in: an alert with no event types chosen gets every
	// change event, but not every newly published CVE (100+ a day).
	if len(f.EventTypes) == 0 && eventType == "new_cve" {
		return false
	}
	if eventType == "malicious_package" {
		return matchMalware(f, c, inv)
	}
	// EPSS predicts exploitation; once a CVE is known to be exploited, a
	// higher prediction is not news. The CVE page still shows the event.
	if eventType == "epss_jump" && (c.KEV || c.Exploited) {
		return false
	}
	if len(f.Vendors) > 0 && !anyKey(f.Vendors, c.Vendors) {
		return false
	}
	if len(f.Products) > 0 && !productMatch(f.Products, c, search.ProductKeys(c.Vendors, c.Products)) {
		return false
	}
	for _, x := range f.Exclude {
		if hasTerm(c.Title, x) {
			return false
		}
	}
	if f.Inventory && !inv.Match(c.Vendors, c.Products, c.Packages) {
		return false
	}
	if len(f.Keywords) > 0 {
		text := strings.ToLower(c.Title + "\n" + c.Description)
		hit := false
		for _, k := range lowerAll(f.Keywords) {
			if k != "" && strings.Contains(text, k) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	if f.MinCVSS > 0 && (c.CVSS == nil || *c.CVSS < f.MinCVSS) {
		return false
	}
	if f.MinEPSS > 0 && c.EPSS < f.MinEPSS {
		return false
	}
	if f.KEVOnly && !c.KEV {
		return false
	}
	if f.RequireExploit && !c.Exploit {
		return false
	}
	return true
}

// matchMalware applies an alert to a malicious package. Dozens are found every
// day, so only inventory alerts get them; CVE filters (CVSS, EPSS, vendor)
// have no meaning here, but an alert limited to KEV stays limited to KEV.
func matchMalware(f account.Filters, c Facts, inv *inventory.Set) bool {
	if !f.Inventory || f.KEVOnly && len(f.EventTypes) == 0 {
		return false
	}
	for _, m := range c.Malware {
		if hit, _ := inv.Malicious(m.Key, m.Whole, m.Versions); hit {
			return true
		}
	}
	return false
}

type Notifier struct {
	DB       *sql.DB
	Accounts account.Store
	HTTP     *http.Client // must be netguard.Client() in production
	BaseURL  string
	Now      func() time.Time
}

// Run matches and sends every interval until ctx is done.
func (n Notifier) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, err := n.MatchNew(ctx); err != nil && ctx.Err() == nil {
			log.Printf("notify match: %v", err)
		}
		if _, err := n.ReleaseHeld(ctx); err != nil && ctx.Err() == nil {
			log.Printf("notify held: %v", err)
		}
		if _, err := n.SendDue(ctx); err != nil && ctx.Err() == nil {
			log.Printf("notify send: %v", err)
		}
		if err := n.Accounts.PurgeExpired(ctx); err != nil && ctx.Err() == nil {
			log.Printf("purge sessions: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (n Notifier) now() time.Time {
	if n.Now != nil {
		return n.Now().UTC()
	}
	return time.Now().UTC()
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// before reports a < b for RFC 3339 timestamps (string order breaks on
// differing fractional-second lengths). Unparseable values are not before.
func before(a, b string) bool {
	x, err1 := time.Parse(time.RFC3339Nano, a)
	y, err2 := time.Parse(time.RFC3339Nano, b)
	return err1 == nil && err2 == nil && x.Before(y)
}

func (n Notifier) facts(ctx context.Context, id string) (Facts, error) {
	var f Facts
	if store.IsMalwareID(id) {
		list, err := store.Store{DB: n.DB}.MalwareByID(ctx, id)
		f.CVEID, f.Malware = id, list
		titles := make([]string, len(list))
		for i, m := range list {
			titles[i] = m.Title()
		}
		f.Title = strings.Join(titles, "; ")
		if len(titles) > 3 {
			f.Title = strings.Join(titles[:3], "; ") + fmt.Sprintf(" and %d more packages", len(titles)-3)
		}
		return f, err
	}
	var vendors, products, cnaVendors, cnaProducts string
	var cvss sql.NullFloat64
	var kevVendor, kevProduct string
	err := n.DB.QueryRowContext(ctx, `SELECT c.id,c.title,c.description,c.vendors,c.products,c.cna_vendors,c.cna_products,c.cvss_score,
		COALESCE((SELECT score FROM epss WHERE cve_id=c.id ORDER BY date DESC LIMIT 1),0),
		EXISTS(SELECT 1 FROM kev WHERE cve_id=c.id),
		`+store.ExploitExistsSQL("c.id")+`,
		EXISTS(SELECT 1 FROM signals WHERE cve_id=c.id AND kind='itw'),
		COALESCE((SELECT vendor_project FROM kev WHERE cve_id=c.id),''),
		COALESCE((SELECT product FROM kev WHERE cve_id=c.id),'')
		FROM cves c WHERE c.id=?`, id).Scan(&f.CVEID, &f.Title, &f.Description, &vendors, &products, &cnaVendors, &cnaProducts, &cvss, &f.EPSS, &f.KEV, &f.Exploit, &f.Exploited, &kevVendor, &kevProduct)
	if err != nil {
		return f, err
	}
	_ = json.Unmarshal([]byte(vendors), &f.Vendors)
	_ = json.Unmarshal([]byte(products), &f.Products)
	var cna []string
	if json.Unmarshal([]byte(cnaVendors), &cna) == nil {
		for _, v := range cna {
			f.Vendors = append(f.Vendors, v)
			if b := BareVendor(v); b != v {
				f.Vendors = append(f.Vendors, b)
			}
		}
	}
	cna = nil
	if json.Unmarshal([]byte(cnaProducts), &cna) == nil {
		f.Products = append(f.Products, cna...)
	}
	if kevVendor != "" {
		f.Vendors = append(f.Vendors, kevVendor, strings.ReplaceAll(kevVendor, " ", "_"))
	}
	if kevProduct != "" {
		f.Products = append(f.Products, kevProduct, strings.ReplaceAll(kevProduct, " ", "_"))
	}
	if cvss.Valid {
		v := cvss.Float64
		f.CVSS = &v
	}
	// Language-ecosystem packages (OSV/GHSA) count as products, both bare
	// ("sharpcompress") and qualified ("npm:tar"), so an alert can name a
	// package whose bare name is ambiguous. Distro packages are left out.
	rows, err := n.DB.QueryContext(ctx, `SELECT DISTINCT ecosystem,package,introduced,fixed FROM affected
		WHERE cve_id=? AND ecosystem IN ('NuGet','npm','Maven','PyPI','Go','Packagist','crates.io','RubyGems','Pub','Hex') LIMIT 500`, id)
	if err != nil {
		return f, err
	}
	defer rows.Close()
	for rows.Next() {
		var p inventory.Pkg
		if err := rows.Scan(&p.Ecosystem, &p.Name, &p.Introduced, &p.Fixed); err != nil {
			return f, err
		}
		f.Packages = append(f.Packages, p)
	}
	return f, rows.Err()
}

// inventories loads the inventories of the owners of inventory alerts.
func (n Notifier) inventories(ctx context.Context, subs []account.Subscription) (map[int64]*inventory.Set, error) {
	for _, s := range subs {
		if s.Filters.Inventory {
			return inventory.Store{DB: n.DB}.Sets(ctx)
		}
	}
	return nil, nil
}

// LoadFacts reads what alert filters are evaluated against for one CVE.
func LoadFacts(ctx context.Context, db *sql.DB, id string) (Facts, error) {
	return Notifier{DB: db}.facts(ctx, id)
}

func (n Notifier) cursor(ctx context.Context) (int64, error) {
	var v string
	err := n.DB.QueryRowContext(ctx, `SELECT value FROM kv_state WHERE key=?`, cursorKey).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(v, 10, 64)
}

// MatchNew creates deliveries for events after the stored cursor. It is
// idempotent: UNIQUE(subscription_id,event_id) drops repeats, and the cursor
// only advances after the batch is committed.
func (n Notifier) MatchNew(ctx context.Context) (int, error) {
	after, err := n.cursor(ctx)
	if err != nil {
		return 0, err
	}
	subs, err := n.Accounts.ActiveSubscriptions(ctx)
	if err != nil {
		return 0, err
	}
	sets, err := n.inventories(ctx, subs)
	if err != nil {
		return 0, err
	}
	rows, err := n.DB.QueryContext(ctx, `SELECT id,cve_id,type,created_at FROM events WHERE id>? ORDER BY id LIMIT 2000`, after)
	if err != nil {
		return 0, err
	}
	var events []Event
	for rows.Next() {
		var e Event
		if err = rows.Scan(&e.ID, &e.CVEID, &e.Type, &e.CreatedAt); err != nil {
			rows.Close()
			return 0, err
		}
		events = append(events, e)
	}
	rows.Close()
	if err = rows.Err(); err != nil || len(events) == 0 {
		return 0, err
	}
	// Read everything first: the DB has one connection, so no query may run
	// on n.DB while the write transaction below is open.
	type match struct {
		sub, event   int64
		status, next string
	}
	var matches []match
	type hold struct {
		sub, event int64
		cve        string
	}
	var holds []hold
	now := n.now()
	cache := map[string]Facts{}
	for _, e := range events {
		f, ok := cache[e.CVEID]
		if !ok {
			if f, err = n.facts(ctx, e.CVEID); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return 0, err
			}
			cache[e.CVEID] = f
		}
		for _, s := range subs {
			if before(e.CreatedAt, s.CreatedAt) {
				continue
			}
			if Match(s.Filters, e.Type, f, sets[s.UserID]) {
				matches = append(matches, match{s.ID, e.ID, "pending", ts(account.NextSend(s.Frequency, now))})
			} else if waitsForCVSS(s.Filters, e.Type, f, sets[s.UserID]) {
				holds = append(holds, hold{s.ID, e.ID, e.CVEID})
			}
		}
	}
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	created := 0
	for _, m := range matches {
		res, err := tx.ExecContext(ctx, `INSERT INTO deliveries(subscription_id,event_id,status,next_attempt_at,created_at) VALUES(?,?,?,NULLIF(?,''),?) ON CONFLICT(subscription_id,event_id) DO NOTHING`, m.sub, m.event, m.status, m.next, ts(now))
		if err != nil {
			return 0, err
		}
		if k, _ := res.RowsAffected(); k > 0 {
			created++
		}
	}
	for _, h := range holds {
		if _, err = tx.ExecContext(ctx, `INSERT INTO held_matches(subscription_id,event_id,cve_id,created_at) VALUES(?,?,?,?) ON CONFLICT DO NOTHING`, h.sub, h.event, h.cve, ts(now)); err != nil {
			return 0, err
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO kv_state(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, cursorKey, strconv.FormatInt(events[len(events)-1].ID, 10)); err != nil {
		return 0, err
	}
	return created, tx.Commit()
}

// Item is one event in an outgoing message.
type Item struct {
	DeliveryID int64           `json:"-"`
	EventID    int64           `json:"event_id"`
	Type       string          `json:"type"`
	CVEID      string          `json:"cve_id"`
	Title      string          `json:"title"`
	CVSS       *float64        `json:"cvss,omitempty"`
	EPSS       float64         `json:"epss"`
	KEV        bool            `json:"kev"`
	URL        string          `json:"url"`
	CreatedAt  string          `json:"created_at"`
	Data       json.RawMessage `json:"data,omitempty"`
}

// SendDue sends every due pending delivery: per subscription, in as many
// messages as the channel's size limits need (split).
func (n Notifier) SendDue(ctx context.Context) (sent int, err error) {
	now := n.now()
	rows, err := n.DB.QueryContext(ctx, `SELECT d.id,d.subscription_id,d.attempts,e.id,e.type,e.cve_id,e.payload,e.created_at
		FROM deliveries d JOIN events e ON e.id=d.event_id JOIN subscriptions s ON s.id=d.subscription_id
		WHERE d.status='pending' AND d.next_attempt_at<=? AND s.active=1 ORDER BY d.subscription_id,e.id LIMIT 5000`, ts(now))
	if err != nil {
		return 0, err
	}
	type due struct {
		subID int64
		items []Item
	}
	attempts := map[int64]map[int64]int{}
	var groups []*due
	bySub := map[int64]*due{}
	for rows.Next() {
		var it Item
		var subID int64
		var tries int
		var payload string
		if err = rows.Scan(&it.DeliveryID, &subID, &tries, &it.EventID, &it.Type, &it.CVEID, &payload, &it.CreatedAt); err != nil {
			rows.Close()
			return 0, err
		}
		if json.Valid([]byte(payload)) && payload != "{}" {
			it.Data = json.RawMessage(payload)
		}
		g := bySub[subID]
		if g == nil {
			g = &due{subID: subID}
			bySub[subID] = g
			groups = append(groups, g)
		}
		if attempts[subID] == nil {
			attempts[subID] = map[int64]int{}
		}
		attempts[subID][it.DeliveryID] = tries
		g.items = append(g.items, it)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return 0, err
	}
	for _, g := range groups {
		var sub account.Subscription
		sub, err = n.subscription(ctx, g.subID)
		if err != nil {
			return sent, err
		}
		for i := range g.items {
			n.enrich(ctx, &g.items[i])
		}
		// Each part is sent and recorded on its own: a part that fails
		// (or is too large for the channel) does not hold back the rest.
		for _, part := range n.split(sub, g.items) {
			k, e := n.sendPart(ctx, sub, part, attempts[g.subID])
			sent += k
			if e != nil {
				return sent, e
			}
		}
	}
	return sent, nil
}

// sendPart sends one message and records the outcome on its deliveries.
func (n Notifier) sendPart(ctx context.Context, sub account.Subscription, items []Item, attempts map[int64]int) (int, error) {
	sendErr := n.send(ctx, sub, items)
	ids := make([]any, len(items))
	prev := 0
	for i, it := range items {
		ids[i] = it.DeliveryID
		prev = max(prev, attempts[it.DeliveryID])
	}
	in := "(?" + strings.Repeat(",?", len(ids)-1) + ")"
	if sendErr == nil {
		_, err := n.DB.ExecContext(ctx, `UPDATE deliveries SET status='sent',sent_at=?,attempts=attempts+1,last_error=NULL WHERE id IN `+in, append([]any{ts(n.now())}, ids...)...)
		if err != nil {
			return 0, err
		}
		return len(items), nil
	}
	tries := prev + 1
	status := "pending"
	if tries >= MaxAttempts {
		status = "failed"
	}
	next := n.now().Add(time.Duration(1<<tries) * time.Minute)
	msg := sendErr.Error()
	if len(msg) > 300 {
		msg = msg[:300]
	}
	log.Printf("notify: subscription %d: %v", sub.ID, sendErr)
	_, err := n.DB.ExecContext(ctx, `UPDATE deliveries SET status=?,attempts=?,next_attempt_at=?,last_error=? WHERE id IN `+in, append([]any{status, tries, ts(next), msg}, ids...)...)
	return 0, err
}

// Message limits per part. Teams rejects payloads over ~28 KB and Slack
// truncates long texts, so parts stay well under both.
const (
	MaxLinesPerMessage = 40
	maxTeamsBytes      = 20 << 10
	maxSlackBytes      = 30 << 10
	maxWebhookBytes    = 256 << 10
)

func maxBytes(channel string) int {
	switch channel {
	case "teams":
		return maxTeamsBytes
	case "slack":
		return maxSlackBytes
	}
	return maxWebhookBytes
}

// split cuts items into parts that each fit one message: at most
// MaxLinesPerMessage CVE lines and maxBytes of payload. The events of one
// CVE stay together; a single CVE that alone exceeds the size is sent alone.
func (n Notifier) split(sub account.Subscription, items []Item) [][]Item {
	var order []string
	byCVE := map[string][]Item{}
	for _, it := range items {
		if _, ok := byCVE[it.CVEID]; !ok {
			order = append(order, it.CVEID)
		}
		byCVE[it.CVEID] = append(byCVE[it.CVEID], it)
	}
	limit := maxBytes(sub.Channel)
	var parts [][]Item
	var cur []Item
	lines := 0
	for _, id := range order {
		next := append(append([]Item(nil), cur...), byCVE[id]...)
		if lines > 0 && (lines+1 > MaxLinesPerMessage || n.size(sub, next) > limit) {
			parts = append(parts, cur)
			next, lines = append([]Item(nil), byCVE[id]...), 0
		}
		cur = next
		lines++
	}
	if len(cur) > 0 {
		parts = append(parts, cur)
	}
	return parts
}

// size is the encoded size of the message send would post for items.
func (n Notifier) size(sub account.Subscription, items []Item) int {
	b, _ := json.Marshal(n.payload(sub, items))
	return len(b)
}

func (n Notifier) subscription(ctx context.Context, id int64) (account.Subscription, error) {
	var userID int64
	if err := n.DB.QueryRowContext(ctx, `SELECT user_id FROM subscriptions WHERE id=?`, id).Scan(&userID); err != nil {
		return account.Subscription{}, err
	}
	return n.Accounts.GetSubscription(ctx, userID, id)
}

func (n Notifier) enrich(ctx context.Context, it *Item) {
	it.URL = n.cveURL(it.CVEID)
	if f, err := n.facts(ctx, it.CVEID); err == nil {
		it.Title, it.CVSS, it.EPSS, it.KEV = f.Title, f.CVSS, f.EPSS, f.KEV
	}
}

func trimSlash(s string) string { return strings.TrimRight(s, "/") }

func (n Notifier) cveURL(id string) string {
	if store.IsMalwareID(id) {
		return trimSlash(n.BaseURL) + "/supply-chain?q=" + url.QueryEscape(id)
	}
	return trimSlash(n.BaseURL) + "/cve/" + id
}

// BareVendor drops a company suffix from a CNA vendor name (search.BareVendor).
func BareVendor(v string) string { return search.BareVendor(v) }

var EventLabels = map[string]string{
	"new_cve":         "New CVE",
	"high_risk_added": "Now high risk", "kev_added": "Added to CISA KEV", "exploited_in_wild": "Reported exploited in the wild", "poc_published": "Public PoC published",
	"exp_published": "Exploit published", "epss_jump": "EPSS jump", "cvss_changed": "CVSS changed", "patch_available": "Patch available",
	"malicious_package": "Malicious package",
}

func label(t string) string {
	if t == "test" {
		return "Test"
	}
	if l := EventLabels[t]; l != "" {
		return l
	}
	return t
}

// itemLabel is label plus what the event payload qualifies: a PoC found
// only on GitHub is marked unverified.
func itemLabel(it Item) string {
	l := label(it.Type)
	if it.Type == "poc_published" && len(it.Data) > 0 {
		var p struct {
			Confidence string `json:"confidence"`
		}
		if json.Unmarshal(it.Data, &p) == nil && p.Confidence == "unverified" {
			l += " (unverified, GitHub)"
		}
	}
	return l
}

// group merges events of the same CVE into one line (digest rule).
type line struct {
	CVEID, Title, URL string
	Labels            []string
	CVSS              *float64
	EPSS              float64
	KEV               bool
}

func group(items []Item) []line {
	idx := map[string]int{}
	var out []line
	for _, it := range items {
		i, ok := idx[it.CVEID]
		if !ok {
			i = len(out)
			idx[it.CVEID] = i
			out = append(out, line{CVEID: it.CVEID, Title: it.Title, URL: it.URL, CVSS: it.CVSS, EPSS: it.EPSS, KEV: it.KEV})
		}
		out[i].Labels = append(out[i].Labels, itemLabel(it))
	}
	return out
}

func (l line) facts() string {
	var p []string
	if l.CVSS != nil {
		p = append(p, fmt.Sprintf("CVSS %.1f", *l.CVSS))
	}
	if l.EPSS > 0 {
		p = append(p, "EPSS "+score.Percent(l.EPSS))
	}
	if l.KEV {
		p = append(p, "KEV")
	}
	return strings.Join(p, " · ")
}

// oneLine collapses whitespace so untrusted titles cannot break message layout.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// payload is the JSON body posted for items on the alert's channel.
func (n Notifier) payload(sub account.Subscription, items []Item) any {
	lines := group(items)
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].KEV && !lines[j].KEV })
	switch sub.Channel {
	case "slack":
		return map[string]string{"text": slackText(sub, lines)}
	case "teams":
		return teamsCard(sub, lines)
	}
	return map[string]any{"subscription": map[string]any{"id": sub.ID, "name": sub.Name}, "events": items}
}

func (n Notifier) send(ctx context.Context, sub account.Subscription, items []Item) error {
	switch sub.Channel {
	case "slack", "teams":
		return n.post(ctx, sub.Target, nil, n.payload(sub, items))
	case "webhook":
		body, _ := json.Marshal(n.payload(sub, items))
		return n.post(ctx, sub.Target, Sign(sub.WebhookSecret, n.now(), body), json.RawMessage(body))
	}
	return fmt.Errorf("unknown channel %q", sub.Channel)
}

// slackEscape escapes the three characters Slack treats as control syntax.
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func slackText(sub account.Subscription, lines []line) string {
	var b strings.Builder
	fmt.Fprintf(&b, "*%s*\n", slackEscape(oneLine(sub.Name)))
	for _, l := range lines {
		fmt.Fprintf(&b, "• <%s|%s> — %s: %s", l.URL, l.CVEID, slackEscape(strings.Join(l.Labels, ", ")), slackEscape(oneLine(l.Title)))
		if f := l.facts(); f != "" {
			fmt.Fprintf(&b, " (%s)", f)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// teamsEscape neutralises Markdown in untrusted text (Adaptive Card TextBlocks
// render Markdown, so a CVE title could otherwise carry a phishing link).
func teamsEscape(s string) string {
	return strings.NewReplacer("\\", "\\\\", "[", "\\[", "]", "\\]", "(", "\\(", ")", "\\)", "*", "\\*", "_", "\\_", "`", "\\`", "<", "&lt;", ">", "&gt;").Replace(s)
}

func teamsCard(sub account.Subscription, lines []line) any {
	body := []map[string]any{{"type": "TextBlock", "text": teamsEscape(oneLine(sub.Name)), "weight": "Bolder", "size": "Medium", "wrap": true}}
	for _, l := range lines {
		text := fmt.Sprintf("[%s](%s) — %s: %s", l.CVEID, l.URL, strings.Join(l.Labels, ", "), teamsEscape(oneLine(l.Title)))
		if f := l.facts(); f != "" {
			text += " (" + f + ")"
		}
		body = append(body, map[string]any{"type": "TextBlock", "text": text, "wrap": true})
	}
	return map[string]any{"type": "message", "attachments": []any{map[string]any{
		"contentType": "application/vnd.microsoft.card.adaptive",
		"content":     map[string]any{"type": "AdaptiveCard", "version": "1.4", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "body": body},
	}}}
}

func (n Notifier) post(ctx context.Context, target string, headers http.Header, payload any) error {
	var body []byte
	if raw, ok := payload.(json.RawMessage); ok {
		body = raw
	} else {
		body, _ = json.Marshal(payload)
	}
	if !strings.HasPrefix(target, "https://") {
		return errors.New("webhook target must be https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Dune-Webhook/1.0")
	for k, v := range headers {
		req.Header[k] = v
	}
	client := n.HTTP
	if client == nil {
		return errors.New("webhook client is not configured")
	}
	resp, err := client.Do(req)
	if err != nil {
		// The error is stored and shown on pages; url.Error would add the
		// webhook URL, which is a credential.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = readLimited(resp, 64<<10)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// SendTest sends one synthetic message so users can check a channel.
func (n Notifier) SendTest(ctx context.Context, sub account.Subscription) error {
	it := Item{Type: "test", CVEID: "CVE-0000-0000", Title: "Test notification from Dune", CreatedAt: ts(n.now())}
	it.URL = strings.TrimRight(n.BaseURL, "/") + "/"
	return n.send(ctx, sub, []Item{it})
}
