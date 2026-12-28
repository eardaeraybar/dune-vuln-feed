package kev

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"dune/internal/source"
	"dune/internal/store"
)

const DefaultURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

type Source struct {
	Store   store.Store
	Client  *source.HTTPClient
	BaseURL string
	Now     func() time.Time
	mu      sync.Mutex
}

func (s *Source) Name() string { return "kev" }

type feed struct {
	Vulnerabilities []entry `json:"vulnerabilities"`
}
type entry struct {
	CVE        string `json:"cveID"`
	Name       string `json:"vulnerabilityName"`
	DateAdded  string `json:"dateAdded"`
	DueDate    string `json:"dueDate"`
	Vendor     string `json:"vendorProject"`
	Product    string `json:"product"`
	Ransomware string `json:"knownRansomwareCampaignUse"`
	Notes      string `json:"notes"`
}

func (s *Source) Fetch(ctx context.Context, _ time.Time) error {
	return source.Run(ctx, s.Store, s.Name(), func(runCtx context.Context) (int, error) { return s.fetch(runCtx) })
}
func (s *Source) fetch(ctx context.Context) (count int, err error) {
	u := s.BaseURL
	if u == "" {
		u = DefaultURL
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if e != nil {
		return 0, e
	}
	client := s.Client
	s.mu.Lock()
	if client == nil {
		if s.Client == nil {
			s.Client = &source.HTTPClient{}
		}
		client = s.Client
	}
	var etag, modified string
	_ = s.Store.DB.QueryRowContext(ctx, `SELECT COALESCE(etag,''),COALESCE(last_modified,'') FROM http_cache WHERE url=?`, u).Scan(&etag, &modified)
	client.SetValidators(u, etag, modified)
	s.mu.Unlock()
	resp, e := client.Do(ctx, req)
	if e != nil {
		return 0, e
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return 0, nil
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("KEV HTTP status %s", resp.Status)
	}
	etag, modified = resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")
	var data feed
	if e = json.NewDecoder(resp.Body).Decode(&data); e != nil {
		return 0, e
	}
	tx, e := s.Store.DB.BeginTx(ctx, nil)
	if e != nil {
		return 0, e
	}
	defer tx.Rollback()
	for _, v := range data.Vulnerabilities {
		if !store.ValidCVEID(v.CVE) {
			continue
		}
		if e = s.Store.EnsureCVE(ctx, tx, v.CVE, v.CVE); e != nil {
			return 0, e
		}
		_, e = s.Store.UpsertKEV(ctx, store.KEV{CVEID: v.CVE, Name: v.Name, DateAdded: v.DateAdded, DueDate: v.DueDate, VendorProject: v.Vendor, Product: v.Product, KnownRansomware: v.Ransomware, Notes: v.Notes}, tx)
		if e != nil {
			return 0, e
		}
		count++
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO http_cache(url,etag,last_modified) VALUES(?,?,?) ON CONFLICT(url) DO UPDATE SET etag=excluded.etag,last_modified=excluded.last_modified`, u, nullString(etag), nullString(modified))
	if e != nil {
		return 0, e
	}
	if e = tx.Commit(); e != nil {
		return 0, e
	}
	return count, nil
}

func nullString(v string) any {
	if v == "" {
		return nil
	}
	return v
}
