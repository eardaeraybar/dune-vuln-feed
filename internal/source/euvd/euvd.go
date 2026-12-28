// Package euvd imports ENISA's EU Vulnerability Database: the exploited list
// (exploited-in-the-wild signal) and EUVD ids for recent records.
package euvd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"dune/internal/source"
	"dune/internal/store"
)

const DefaultBase = "https://euvdservices.enisa.europa.eu/api"

type Source struct {
	Store  store.Store
	Client *source.HTTPClient
	Base   string
	// Pages of 100 recent records to read for EUVD ids (default 5).
	Pages int
	Now   func() time.Time
}

func (s *Source) Name() string { return "euvd" }

func (s *Source) Fetch(ctx context.Context, _ time.Time) error {
	return source.Run(ctx, s.Store, s.Name(), s.fetch)
}

type record struct {
	ID             string `json:"id"`
	Aliases        string `json:"aliases"`
	ExploitedSince string `json:"exploitedSince"`
}

var cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

func (s *Source) list(ctx context.Context, c *source.HTTPClient, u string) ([]record, error) {
	resp, err := source.Get(ctx, s.Store, c, u, false, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var raw json.RawMessage
	if err = json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}
	var out []record
	if json.Unmarshal(raw, &out) == nil {
		return out, nil
	}
	var page struct {
		Items []record `json:"items"`
	}
	if err = json.Unmarshal(raw, &page); err != nil {
		return nil, fmt.Errorf("euvd: unexpected response shape")
	}
	return page.Items, nil
}

func (s *Source) fetch(ctx context.Context) (int, error) {
	base := strings.TrimRight(s.Base, "/")
	if base == "" {
		base = DefaultBase
	}
	c := s.Client
	if c == nil {
		c = &source.HTTPClient{}
	}
	exploited, err := s.list(ctx, c, base+"/exploitedvulnerabilities?size=100")
	if err != nil {
		return 0, err
	}
	var recent []record
	pages := s.Pages
	if pages <= 0 {
		pages = 5
	}
	for p := 0; p < pages; p++ {
		q := url.Values{"size": {"100"}, "page": {fmt.Sprint(p)}, "fromScore": {"0"}}
		items, err := s.list(ctx, c, base+"/search?"+q.Encode())
		if err != nil {
			return 0, err
		}
		recent = append(recent, items...)
		if len(items) < 100 {
			break
		}
	}
	known, err := source.KnownCVEs(ctx, s.Store.DB)
	if err != nil {
		return 0, err
	}
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := source.TS(source.Now(s.Now))
	count := 0
	link := func(id string) string { return "https://euvd.enisa.europa.eu/vulnerability/" + id }
	for _, r := range exploited {
		for _, cve := range cveRe.FindAllString(r.Aliases, -1) {
			if err = s.Store.EnsureCVE(ctx, tx, cve, ""); err != nil {
				return 0, err
			}
			known[cve] = true
			changed, err := s.Store.UpsertSignal(ctx, store.Signal{CVEID: cve, Source: "euvd", Kind: "itw", Value: "Exploited since " + r.ExploitedSince, URL: link(r.ID)}, now, tx)
			if err != nil {
				return 0, err
			}
			if changed {
				count++
			}
		}
	}
	for _, r := range append(recent, exploited...) {
		for _, cve := range cveRe.FindAllString(r.Aliases, -1) {
			if !known[cve] || !strings.HasPrefix(r.ID, "EUVD-") {
				continue
			}
			if _, err = s.Store.UpsertSignal(ctx, store.Signal{CVEID: cve, Source: "euvd", Kind: "euvd_id", Value: r.ID, URL: link(r.ID)}, now, tx); err != nil {
				return 0, err
			}
		}
	}
	return count, tx.Commit()
}
