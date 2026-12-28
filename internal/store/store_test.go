package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dune/internal/db"
)

func TestSetManualRiskStoresAndUpdatesReason(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "manual.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := Store{DB: d}
	ctx := context.Background()
	if err := s.EnsureCVE(ctx, nil, "CVE-2025-9876", "CVE-2025-9876"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetManualRisk(ctx, "CVE-2025-9876", "reviewed", nil, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	var reason string
	if err := d.QueryRow(`SELECT reason FROM manual_risk WHERE cve_id=?`, "CVE-2025-9876").Scan(&reason); err != nil || reason != "reviewed" {
		t.Fatalf("reason=%q err=%v", reason, err)
	}
}

func TestUpsertCVEReportsInsertNoopAndChange(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "store.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := Store{DB: d}
	ctx := context.Background()
	v := CVE{ID: "CVE-2025-1234", Title: "first", CWE: []string{"CWE-79"}, Vendors: []string{}, Products: []string{}, References: []Reference{}}
	got, err := s.UpsertCVE(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Changed || got.Old != nil || got.New == nil {
		t.Fatalf("insert change = %+v", got)
	}
	got, err = s.UpsertCVE(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	if got.Changed || got.Old == nil {
		t.Fatalf("no-op change = %+v", got)
	}
	v.Title = "updated"
	got, err = s.UpsertCVE(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Changed || got.Old == nil || got.Old.Title != "first" || got.New.Title != "updated" {
		t.Fatalf("update change = %+v", got)
	}
	read, err := s.GetCVE(ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if read.Title != "updated" || len(read.CWE) != 1 {
		t.Fatalf("stored CVE = %+v", read)
	}
}

func TestListHighRiskFiltersPaginationAndListEvents(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "list.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := Store{DB: d}
	ctx := context.Background()
	for i, v := range []CVE{
		{ID: "CVE-2025-1001", Title: "50% issue", Description: "needle", Published: "2025-01-01", Vendors: []string{"Acme"}},
		{ID: "CVE-2025-1002", Title: "plain", Description: "other", Published: "2025-02-01", Vendors: []string{"Acme"}},
		{ID: "CVE-2025-1003", Title: "third", Description: "other", Published: "2025-03-01", Vendors: []string{"Other"}},
	} {
		if _, err := s.UpsertCVE(ctx, v); err != nil {
			t.Fatal(err)
		}
		if _, err := s.SetRisk(ctx, Risk{CVEID: v.ID, High: true, Reasons: []string{"kev"}, Since: string(rune('a' + i))}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddEvent(ctx, Event{CVEID: v.ID, Type: "changed", Payload: "{}", CreatedAt: "2025-01-01"}); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name             string
		filter           ListFilter
		page, size, want int
	}{
		{"all", ListFilter{}, 1, 50, 3}, {"query", ListFilter{Query: "needle"}, 1, 50, 1},
		{"vendor", ListFilter{Vendor: "Acme"}, 1, 50, 2}, {"since", ListFilter{Since: "2025-02-01"}, 1, 50, 2},
		{"until", ListFilter{Until: "2025-02-01"}, 1, 50, 2}, {"pagination", ListFilter{}, 2, 1, 1},
		{"escaped percent", ListFilter{Query: "50%"}, 1, 50, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, total, e := s.ListHighRisk(ctx, tc.filter, tc.page, tc.size)
			if e != nil {
				t.Fatal(e)
			}
			if len(got) != tc.want {
				t.Fatalf("rows=%d want %d", len(got), tc.want)
			}
			if tc.name == "pagination" && total != 3 {
				t.Fatalf("total=%d", total)
			}
		})
	}
	events, err := s.ListEvents(ctx, "CVE-2025-1001")
	if err != nil || len(events) != 1 {
		t.Fatalf("events=%+v err=%v", events, err)
	}
}

func TestListHighRiskUsesKEVMetadataForStub(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "kev-list.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := Store{DB: d}
	ctx := context.Background()
	const id = "CVE-2025-9876"
	if err := s.EnsureCVE(ctx, nil, id, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpsertKEV(ctx, KEV{CVEID: id, Name: "Example vulnerability", VendorProject: "Example Vendor", Product: "Example Product"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetRisk(ctx, Risk{CVEID: id, High: true, Since: "2025-01-01"}); err != nil {
		t.Fatal(err)
	}
	items, _, err := s.ListHighRisk(ctx, ListFilter{}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Title != "Example vulnerability" {
		t.Fatalf("list title = %q (rows %d)", func() string {
			if len(items) == 0 {
				return ""
			}
			return items[0].Title
		}(), len(items))
	}
	if joinVP(items[0].VendorProducts, ",") != "Example Vendor Example Product" {
		t.Fatalf("vendor/products = %v", items[0].VendorProducts)
	}
}

func TestListHighRiskReturnsDisplayFactsAndHidesRejected(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "list-facts.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := Store{DB: d}
	ctx := context.Background()
	v := CVE{ID: "CVE-2025-5555", Title: "facts", Vendors: []string{"a", "b", "c", "d"}, Products: []string{"one", "two", "three", "four"}, References: []Reference{{URL: "https://example.test", Tags: []string{"Patch"}}}}
	if _, err = s.UpsertCVE(ctx, v); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetRisk(ctx, Risk{CVEID: v.ID, High: true, Reasons: []string{"risk reason"}, Since: "2025-01-01"}); err != nil {
		t.Fatal(err)
	}
	_, err = d.Exec(`INSERT INTO epss(cve_id,score,percentile,date) VALUES(?,?,?,?)`, v.ID, .1234, .9876, "2025-01-01")
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.Exec(`INSERT INTO kev(cve_id) VALUES(?)`, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.Exec(`INSERT INTO exploits(cve_id,kind,source,url,first_seen) VALUES(?,?,?,?,?)`, v.ID, "poc", "test", "https://example.test", "2025-01-01")
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := s.ListHighRisk(ctx, ListFilter{}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("rows=%d", len(got))
	}
	item := got[0]
	if item.EPSSScore == nil || *item.EPSSScore != .1234 || item.EPSSPercentile == nil || *item.EPSSPercentile != .9876 {
		t.Fatalf("EPSS=%v/%v", item.EPSSScore, item.EPSSPercentile)
	}
	if strings.Join(item.Badges, ",") != "KEV,PoC,Patch" {
		t.Fatalf("badges=%v", item.Badges)
	}
	if joinVP(item.VendorProducts, ",") != "one,two,+2" {
		t.Fatalf("pairs=%v", item.VendorProducts)
	}
	if _, err = d.Exec(`UPDATE cves SET rejected=1 WHERE id=?`, v.ID); err != nil {
		t.Fatal(err)
	}
	got, _, err = s.ListHighRisk(ctx, ListFilter{All: true}, 1, 50)
	if err != nil || len(got) != 0 {
		t.Fatalf("rejected rows=%d err=%v", len(got), err)
	}
}

func TestListHighRiskOrdersByPublished(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "list-order.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := Store{DB: d}
	ctx := context.Background()
	items := []CVE{
		{ID: "CVE-2020-0001", Title: "old id, recent published", Published: "2025-04-01"},
		{ID: "CVE-2025-0002", Title: "kev signal", Published: "2025-03-01"},
		{ID: "CVE-2025-0003", Title: "risk signal", Published: "2025-02-01"},
	}
	for _, item := range items {
		if _, err := s.UpsertCVE(ctx, item); err != nil {
			t.Fatal(err)
		}
		if _, err := s.SetRisk(ctx, Risk{CVEID: item.ID, High: true, Reasons: []string{"kev"}, Since: "2024-01-01"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`INSERT INTO kev(cve_id,date_added) VALUES(?,?)`, items[1].ID, "2025-06-01"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE risk SET since=? WHERE cve_id=?`, "2025-07-01", items[2].ID); err != nil {
		t.Fatal(err)
	}
	got, _, err := s.ListHighRisk(ctx, ListFilter{}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	// Newer KEV / risk dates must not lift older CVEs: the list is by publish date.
	want := []string{items[0].ID, items[1].ID, items[2].ID}
	if len(got) != len(want) {
		t.Fatalf("got %d rows, want %d", len(got), len(want))
	}
	for i, row := range got {
		if row.ID != want[i] {
			t.Fatalf("row %d = %s, want %s", i, row.ID, want[i])
		}
	}
}

func TestNilSlicesPersistAsJSONArrays(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "nil.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := Store{DB: d}
	ctx := context.Background()
	if _, err = s.UpsertCVE(ctx, CVE{ID: "CVE-2025-9999"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCVE(ctx, "CVE-2025-9999")
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]string{"cwe": got.CWE, "vendors": got.Vendors, "products": got.Products} {
		b, _ := json.Marshal(raw)
		if string(b) != "[]" {
			t.Errorf("%s=%s", name, b)
		}
	}
	var stored string
	if err = d.QueryRow(`SELECT "references" FROM cves WHERE id=?`, got.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(stored) != "[]" {
		t.Fatalf("references=%s", stored)
	}
}

func TestWriteMethodsUseOptionalTransaction(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "tx.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := Store{DB: d}
	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.UpsertCVE(ctx, CVE{ID: "CVE-2025-4321"}, tx); err != nil {
		t.Fatal(err)
	}
	if _, err = s.UpsertKEV(ctx, KEV{CVEID: "CVE-2025-4321"}, tx); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetRisk(ctx, Risk{CVEID: "CVE-2025-4321", High: true, Reasons: []string{"kev"}}, tx); err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err = s.GetCVE(ctx, "CVE-2025-4321"); err == nil {
		t.Fatal("transaction writes escaped rollback")
	}
}

func TestUpsertKEVReportsChanges(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "kev.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := Store{DB: d}
	ctx := context.Background()
	if _, err = s.UpsertCVE(ctx, CVE{ID: "CVE-2025-9876"}); err != nil {
		t.Fatal(err)
	}
	v := KEV{CVEID: "CVE-2025-9876", DateAdded: "2025-01-01"}
	c, err := s.UpsertKEV(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Changed {
		t.Fatal("expected insert change")
	}
	c, err = s.UpsertKEV(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	if c.Changed {
		t.Fatal("expected no-op")
	}
	v.Notes = "updated"
	c, err = s.UpsertKEV(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Changed || c.Old.Notes != "" {
		t.Fatalf("expected update with old value, got %+v", c)
	}
}

// AddEvent inserts an event directly (tests only).
func (s Store) AddEvent(ctx context.Context, v Event) (int64, error) {
	r, e := s.DB.ExecContext(ctx, `INSERT INTO events(cve_id,type,payload,created_at) VALUES(?,?,?,?)`, v.CVEID, v.Type, v.Payload, v.CreatedAt)
	if e != nil {
		return 0, e
	}
	return r.LastInsertId()
}

func joinVP(in []VendorProduct, sep string) string {
	var out []string
	for _, v := range in {
		out = append(out, v.String())
	}
	return strings.Join(out, sep)
}

func TestVendorProducts(t *testing.T) {
	ranked := RankProducts([]string{"cloud_foundation", "vcenter_server", "esxi"}, "VMware vCenter contains an authentication bypass", "Affects VMware Cloud Foundation and vCenter Server")
	if got := joinVP(vendorProducts([]string{"vmware"}, ranked, nil), "|"); got != "vmware vcenter_server|vmware cloud_foundation|+1" {
		t.Errorf("one vendor: %q", got)
	}
	owners := map[string]map[string]int{"windows_10": {"microsoft": 9}, "jre": {"oracle": 45, "sun": 9}}
	if got := joinVP(vendorProducts([]string{"microsoft", "siemens"}, []string{"windows_10", "sipass"}, owners), "|"); got != "microsoft windows_10|sipass" {
		t.Errorf("an unknown owner must not be guessed: %q", got)
	}
	if got := joinVP(vendorProducts([]string{"sun", "oracle"}, []string{"jre"}, owners), "|"); got != "oracle jre" {
		t.Errorf("most common owner: %q", got)
	}
	if got := joinVP(vendorProducts([]string{"solo"}, nil, nil), "|"); got != "solo" {
		t.Errorf("vendor only: %q", got)
	}
}

func TestProductOwnersUseSingleVendorCVEs(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s, ctx := Store{DB: d}, context.Background()
	for _, c := range []CVE{
		{ID: "CVE-2026-1001", Vendors: []string{"microsoft"}, Products: []string{"windows_10"}},
		{ID: "CVE-2026-1002", Vendors: []string{"siemens"}, Products: []string{"sipass"}},
		{ID: "CVE-2026-1003", Vendors: []string{"microsoft", "siemens"}, Products: []string{"sipass", "windows_10"}, Published: "2026-12-01"},
	} {
		if _, err = s.UpsertCVE(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.RescoreAll(ctx, 10, time.Now(), nil); err != nil { // fills the search index
		t.Fatal(err)
	}
	got, _, err := s.ListHighRisk(ctx, ListFilter{All: true}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range got {
		if c.ID == "CVE-2026-1003" {
			if v := joinVP(c.VendorProducts, "|"); v != "siemens sipass|microsoft windows_10" {
				t.Fatalf("pairs=%q", v)
			}
			return
		}
	}
	t.Fatal("CVE not listed")
}
