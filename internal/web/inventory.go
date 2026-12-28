package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"dune/internal/inventory"
	"dune/internal/notify"
)

// inventory reads through the page pool, which may be read-only;
// inventoryWriter uses the writer connection the account store holds.
func (s Server) inventory() inventory.Store {
	return inventory.Store{DB: s.Store.DB, Now: s.Now}
}

func (s Server) inventoryWriter() inventory.Store {
	return inventory.Store{DB: s.Accounts.DB, Now: s.Now}
}

// Limits of the inventory page: items listed, and the CVEs a check reads.
const (
	inventoryShown     = 1000
	inventoryCheckCVEs = 4000
	inventoryCheckHits = 200
)

type ecoChip struct {
	Name   string
	Count  int
	Active bool
}

type invAlert struct {
	ID     int64
	Name   string
	Active bool
}

type invHit struct {
	CVEID, Title string
	CVSS         *float64
	KEV, Exploit bool
	Hits         []string
}

func (s Server) inventoryPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	flash := ""
	// The flash is rebuilt from numbers and known names only, so a crafted
	// link cannot put arbitrary text on the page.
	if a, err := strconv.Atoi(q.Get("added")); err == nil {
		u, _ := strconv.Atoi(q.Get("updated"))
		format := "a list"
		for _, f := range inventory.Formats {
			if f == q.Get("format") {
				format = f
			}
		}
		flash = fmt.Sprintf("Imported %s: %d added, %d updated.", format, a, u)
	}
	if d := q.Get("deleted"); d != "" {
		flash = d + " removed."
	}
	s.renderInventory(w, r, http.StatusOK, flash, "")
}

func (s Server) renderInventory(w http.ResponseWriter, r *http.Request, status int, flash, errMsg string) {
	ctx := r.Context()
	uid := state(r).session.Owner
	store := s.inventory()
	items, err := store.List(ctx, uid)
	if err != nil {
		s.message(w, r, 500, "Something Went Wrong", "Please try again later.")
		return
	}
	q := r.URL.Query()
	filter := strings.ToLower(strings.TrimSpace(q.Get("q")))
	kind := q.Get("type")
	if kind != "package" && kind != "product" {
		kind = ""
	}
	eco := inventory.Ecosystem(q.Get("eco"))
	if eco != "" {
		kind = "package"
	}
	var shown []inventory.Item
	packages, vendorsAll, matching := 0, 0, 0
	ecoCount := map[string]int{}
	for _, it := range items {
		switch {
		case it.Kind == "package":
			packages++
			ecoCount[it.Ecosystem]++
		case it.Name == inventory.AnyProduct:
			vendorsAll++
		}
		if kind != "" && it.Kind != kind || eco != "" && it.Ecosystem != eco {
			continue
		}
		if filter != "" && !strings.Contains(strings.ToLower(it.Label()+" "+it.Version), filter) {
			continue
		}
		matching++
		if len(shown) < inventoryShown {
			shown = append(shown, it)
		}
	}
	var ecos []ecoChip
	for _, e := range inventory.Ecosystems {
		if n := ecoCount[e]; n > 0 {
			ecos = append(ecos, ecoChip{e, n, e == eco})
		}
	}
	var alerts []invAlert
	if subs, err := s.Accounts.ListSubscriptions(ctx, uid); err == nil {
		for _, sub := range subs {
			if sub.Filters.Inventory {
				alerts = append(alerts, invAlert{sub.ID, sub.Name, sub.Active})
			}
		}
	}
	data := map[string]any{"PageTitle": "Inventory", "Items": shown, "Total": len(items), "Packages": packages, "Products": len(items) - packages,
		"WholeVendors": vendorsAll, "Ecos": ecos, "Kind": kind, "Eco": eco, "Matching": matching, "Alerts": alerts, "AnyProduct": inventory.AnyProduct,
		"Filter": filter, "Truncated": matching > len(shown), "Flash": flash, "Error": errMsg,
		"Formats": inventory.Formats, "Max": inventory.MaxItems}
	if list, err := s.inventoryMalware(ctx, inventory.NewSet(items)); err != nil {
		log.Printf("inventory malware: %v", err)
	} else {
		data["Malware"] = list
	}
	if days, _ := strconv.Atoi(r.URL.Query().Get("check")); days > 0 && len(items) > 0 {
		days = min(days, 90)
		hits, scanned, err := s.inventoryCheck(ctx, inventory.NewSet(items), days)
		if err != nil {
			log.Printf("inventory check: %v", err)
		}
		data["Checked"], data["CheckDays"], data["Hits"], data["Scanned"] = true, days, hits, scanned
	}
	s.render(w, r, status, "inventory.html", data)
}

// inventoryCheck matches the inventory against CVEs with any event in the
// last days, newest first; it reads at most inventoryCheckCVEs of them.
func (s Server) inventoryCheck(ctx context.Context, set *inventory.Set, days int) ([]invHit, int, error) {
	since := s.now().UTC().AddDate(0, 0, -days).Format(time.RFC3339Nano)
	rows, err := s.Store.DB.QueryContext(ctx, `SELECT cve_id FROM events WHERE created_at>=? GROUP BY cve_id ORDER BY max(id) DESC LIMIT ?`, since, inventoryCheckCVEs)
	if err != nil {
		return nil, 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	// The DB has one connection: the ids are read before facts queries run.
	var out []invHit
	for _, id := range ids {
		f, err := notify.LoadFacts(ctx, s.Store.DB, id)
		if err != nil {
			continue
		}
		if h := set.Hits(f.Vendors, f.Products, f.Packages, 5); len(h) > 0 {
			out = append(out, invHit{CVEID: id, Title: f.Title, CVSS: f.CVSS, KEV: f.KEV, Exploit: f.Exploit, Hits: h})
			if len(out) >= inventoryCheckHits {
				break
			}
		}
	}
	return out, len(ids), rows.Err()
}

func (s Server) inventoryImport(w http.ResponseWriter, r *http.Request) {
	uid := state(r).session.Owner
	var data []byte
	source := strings.TrimSpace(r.PostFormValue("source"))
	file, hdr, err := r.FormFile("file")
	name := ""
	switch {
	case err == nil:
		defer file.Close()
		data, err = io.ReadAll(io.LimitReader(file, inventory.MaxFileBytes+1))
		if err != nil {
			s.renderInventory(w, r, http.StatusBadRequest, "", "Could not read the file.")
			return
		}
		name = path.Base(strings.ReplaceAll(hdr.Filename, "\\", "/"))
	case errors.Is(err, http.ErrMissingFile), errors.Is(err, http.ErrNotMultipart):
		data = []byte(r.PostFormValue("items"))
		name = "list.txt"
		if source == "" {
			source = "Manual entry"
		}
	default:
		s.renderInventory(w, r, http.StatusBadRequest, "", "The upload failed (files up to 8 MB).")
		return
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		s.renderInventory(w, r, http.StatusBadRequest, "", "Choose a file or enter at least one item.")
		return
	}
	if source == "" {
		source = name
	}
	if len(source) > 100 {
		source = source[:100]
	}
	items, format, err := inventory.Parse(name, data)
	if err != nil {
		s.renderInventory(w, r, http.StatusBadRequest, "", err.Error())
		return
	}
	// A re-imported file replaces what it added before; manual entries add up.
	added, updated, err := s.inventoryWriter().Add(r.Context(), uid, items, source, r.PostFormValue("replace") == "1")
	if err != nil {
		msg := "Could not save the inventory."
		if errors.Is(err, inventory.ErrLimit) {
			msg = err.Error()
		} else {
			log.Printf("inventory import: %v", err)
		}
		s.renderInventory(w, r, http.StatusBadRequest, "", msg)
		return
	}
	forgetInventory(uid)
	if back := cveReturn(r); back != "" {
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	v := url.Values{"added": {strconv.Itoa(added)}, "updated": {strconv.Itoa(updated)}, "source": {source}, "format": {format}}
	http.Redirect(w, r, "/inventory?"+v.Encode(), http.StatusSeeOther)
}

// inventoryDelete removes one item.
func (s Server) inventoryDelete(w http.ResponseWriter, r *http.Request) {
	uid := state(r).session.Owner
	defer forgetInventory(uid)
	id, _ := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	err := s.inventoryWriter().Delete(r.Context(), uid, id)
	if err != nil {
		log.Printf("inventory delete: %v", err)
		s.message(w, r, 500, "Something Went Wrong", "Please try again later.")
		return
	}
	http.Redirect(w, r, "/inventory?"+url.Values{"deleted": {"1 item"}}.Encode(), http.StatusSeeOther)
}
