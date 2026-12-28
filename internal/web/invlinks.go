package web

import (
	"context"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dune/internal/inventory"
	"dune/internal/notify"
	"dune/internal/search"
	"dune/internal/store"
)

// userSet loads one user's inventory as a match set (nil when empty).
func (s Server) userSet(ctx context.Context, uid int64) (*inventory.Set, int, error) {
	items, err := s.inventory().List(ctx, uid)
	if err != nil || len(items) == 0 {
		return nil, 0, err
	}
	return inventory.NewSet(items), len(items), nil
}

// cveInventory says how a CVE relates to the signed-in user's inventory:
// the items it hits, or the lines that would add it.
func (s Server) cveInventory(ctx context.Context, uid int64, id string, vendors, products []string) (hits, add []string, count int) {
	set, count, err := s.userSet(ctx, uid)
	if err != nil {
		return nil, nil, 0
	}
	f, err := notify.LoadFacts(ctx, s.Store.DB, id)
	if err != nil {
		return nil, nil, count
	}
	if set != nil {
		if hits = set.Hits(f.Vendors, f.Products, f.Packages, 6); len(hits) > 0 {
			return hits, nil, count
		}
	}
	seen := map[string]bool{}
	push := func(line string) {
		if !seen[line] && len(add) < 6 {
			seen[line] = true
			add = append(add, line)
		}
	}
	for _, p := range f.Packages {
		if eco := inventory.Ecosystem(p.Ecosystem); eco != "" && p.Name != "" {
			push(eco + ":" + p.Name)
		}
	}
	if len(add) == 0 && len(vendors) == 1 {
		v := search.NormName(vendors[0])
		for _, p := range products {
			if p = search.NormName(p); search.ValidName(v) && search.ValidName(p) {
				push(v + "," + p)
			}
		}
	}
	return nil, add, count
}

// inventoryLine is an "add to inventory" line for display: "fortinet,fortiweb"
// reads "fortinet fortiweb"; packages ("npm:tar") stay as they are.
func inventoryLine(line string) string {
	vendor, product, ok := strings.Cut(line, ",")
	if !ok {
		return line
	}
	return software(inventory.Item{Kind: "product", Vendor: vendor, Name: product}.Label())
}

// invSummary is the overview card: CVEs with events in the last week that
// touch the user's inventory.
type invSummary struct {
	Items, Scanned, Total, KEV, Exploit int
	Top                                 []invHit
	Truncated                           bool
}

const invSummaryDays, invSummaryTop, invSummaryTTL = 7, 6, 10 * time.Minute

var invCache = struct {
	sync.Mutex
	m map[int64]invCached
}{m: map[int64]invCached{}}

// invGen counts inventory changes: a result computed from the inventory
// before a change is not cached after it.
var invGen atomic.Int64

type invCached struct {
	at time.Time
	v  *invSummary
}

// forgetInventory drops a user's cached summary after the inventory changes.
func forgetInventory(uid int64) {
	invGen.Add(1)
	invCache.Lock()
	delete(invCache.m, uid)
	invCache.Unlock()
	invMatchCache.Lock()
	delete(invMatchCache.m, uid)
	invMatchCache.Unlock()
}

func (s Server) inventorySummary(ctx context.Context, uid int64) *invSummary {
	return s.freshSummary(ctx, uid, invSummaryTTL)
}

// freshSummary recomputes a cached summary that is older than maxAge.
func (s Server) freshSummary(ctx context.Context, uid int64, maxAge time.Duration) *invSummary {
	now, gen := time.Now(), invGen.Load()
	invCache.Lock()
	c, ok := invCache.m[uid]
	invCache.Unlock()
	if ok && now.Sub(c.at) < maxAge {
		return c.v
	}
	set, count, err := s.userSet(ctx, uid)
	if err != nil {
		return nil
	}
	var v *invSummary
	if set != nil {
		hits, scanned, err := s.inventoryCheck(ctx, set, invSummaryDays)
		if err != nil {
			return nil
		}
		v = &invSummary{Items: count, Scanned: scanned, Total: len(hits), Truncated: len(hits) >= inventoryCheckHits}
		for _, h := range hits {
			if h.KEV {
				v.KEV++
			}
			if h.Exploit {
				v.Exploit++
			}
		}
		sort.SliceStable(hits, func(i, j int) bool { return hitRank(hits[i]) > hitRank(hits[j]) })
		v.Top = hits[:min(len(hits), invSummaryTop)]
	}
	invCache.Lock()
	if gen == invGen.Load() {
		invCache.m[uid] = invCached{now, v}
	}
	invCache.Unlock()
	return v
}

func hitRank(h invHit) float64 {
	r := 0.0
	if h.KEV {
		r += 200
	}
	if h.Exploit {
		r += 100
	}
	if h.CVSS != nil {
		r += *h.CVSS
	}
	return r
}

// cveReturn is where an "add to inventory" form on a CVE page goes back to.
func cveReturn(r *http.Request) string {
	id, ok := strings.CutPrefix(r.PostFormValue("back"), "/cve/")
	if ok && store.ValidCVEID(id) {
		return "/cve/" + id + "?inv=added"
	}
	return ""
}

// invMatches is every CVE that touches a user's inventory, for the
// "My inventory" filter on CVE lists. Hits maps a CVE to the items it hits.
type invMatches struct {
	IDs       []string
	Hits      map[string][]string
	Truncated bool
}

// Candidate CVEs are found through the indexes, then checked with the same
// matcher the alerts use (versions included). Very broad inventories are
// cut off at invMaxCandidates.
const invMaxCandidates, invMatchTTL = 40000, 10 * time.Minute

var invMatchCache = struct {
	sync.Mutex
	m map[int64]invMatchCached
}{m: map[int64]invMatchCached{}}

type invMatchCached struct {
	at time.Time
	v  *invMatches
}

func (s Server) inventoryMatches(ctx context.Context, uid int64) (*invMatches, error) {
	return s.freshMatches(ctx, uid, invMatchTTL)
}

// freshMatches recomputes cached matches that are older than maxAge.
func (s Server) freshMatches(ctx context.Context, uid int64, maxAge time.Duration) (*invMatches, error) {
	now, gen := time.Now(), invGen.Load()
	invMatchCache.Lock()
	c, ok := invMatchCache.m[uid]
	invMatchCache.Unlock()
	if ok && now.Sub(c.at) < maxAge {
		return c.v, nil
	}
	items, err := s.inventory().List(ctx, uid)
	if err != nil {
		return nil, err
	}
	var v *invMatches
	if len(items) > 0 {
		if v, err = s.computeMatches(ctx, items); err != nil {
			return nil, err
		}
	}
	invMatchCache.Lock()
	if gen == invGen.Load() {
		invMatchCache.m[uid] = invMatchCached{now, v}
	}
	invMatchCache.Unlock()
	return v, nil
}

func (s Server) computeMatches(ctx context.Context, items []inventory.Item) (*invMatches, error) {
	set := inventory.NewSet(items)
	cand := map[string]bool{}
	collect := func(query string, args ...any) error {
		rows, err := s.Store.DB.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				cand[id] = true
			}
		}
		return rows.Err()
	}
	prefix := func(kind, p string) error {
		if p == "" {
			return nil
		}
		return collect(`SELECT cve_id FROM cve_index WHERE kind=? AND value>=? AND value<?`, kind, p, p+"\U0010FFFF")
	}
	var pkgNames []any
	for _, it := range items {
		switch {
		case it.Kind == "package":
			n := it.Name
			for _, v := range []string{n, strings.ToLower(n), strings.ReplaceAll(strings.ToLower(n), "_", "-"), strings.ReplaceAll(strings.ToLower(n), "-", "_"), strings.ReplaceAll(strings.ToLower(n), ".", "-")} {
				pkgNames = append(pkgNames, v)
			}
		case it.Name == inventory.AnyProduct:
			if err := prefix("vendor_key", search.NameKey(search.BareVendor(it.Vendor))); err != nil {
				return nil, err
			}
		default:
			n, vk := search.NameKey(it.Name), search.NameKey(search.BareVendor(it.Vendor))
			keys := []string{n}
			if it.Vendor != "" {
				keys = append(keys, search.NameKey(it.Vendor+" "+it.Name))
				if vk != "" && strings.HasPrefix(n, vk) && len(n) > len(vk) {
					keys = append(keys, n[len(vk):])
				}
			}
			for _, k := range keys {
				if err := prefix("product_key", k); err != nil {
					return nil, err
				}
			}
		}
	}
	for len(pkgNames) > 0 {
		chunk := pkgNames[:min(len(pkgNames), 500)]
		pkgNames = pkgNames[len(chunk):]
		if err := collect(`SELECT DISTINCT cve_id FROM affected WHERE package IN (?`+strings.Repeat(",?", len(chunk)-1)+`)`, chunk...); err != nil {
			return nil, err
		}
	}
	ids := make([]string, 0, len(cand))
	for id := range cand {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	v := &invMatches{Hits: map[string][]string{}}
	if len(ids) > invMaxCandidates {
		// Newest ids first: CVE ids sort by year, then number as text.
		sort.Slice(ids, func(i, j int) bool { return cveLess(ids[j], ids[i]) })
		ids, v.Truncated = ids[:invMaxCandidates], true
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f, err := notify.LoadFacts(ctx, s.Store.DB, id)
		if err != nil {
			continue
		}
		if h := set.Hits(f.Vendors, f.Products, f.Packages, 3); len(h) > 0 {
			v.IDs = append(v.IDs, id)
			v.Hits[id] = h
		}
	}
	return v, nil
}

// cveLess orders CVE ids by year and number.
func cveLess(a, b string) bool {
	if len(a) != len(b) && a[:9] == b[:9] {
		return len(a) < len(b)
	}
	return a < b
}

// userMatches is the signed-in user's inventory matches (nil without an
// inventory or on error: lists then simply show no inventory marks).
func (s Server) userMatches(r *http.Request) *invMatches {
	st := state(r)
	if st == nil || st.session == nil {
		return nil
	}
	m, err := s.inventoryMatches(r.Context(), st.session.Owner)
	if err != nil {
		log.Printf("inventory matches: %v", err)
		return nil
	}
	return m
}

// invHitsOf is a CVE list's inventory marks: nil-safe for templates.
func invHitsOf(v any) map[string][]string {
	if m, ok := v.(*invMatches); ok && m != nil {
		return m.Hits
	}
	return nil
}
