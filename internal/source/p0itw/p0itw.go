// Package p0itw imports Project Zero's "0day In the Wild" spreadsheet: every
// yearly tab is exported as CSV; each row is an exploited-in-the-wild signal.
package p0itw

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"dune/internal/source"
	"dune/internal/store"
)

const SheetID = "1lkNJ0uQwbeC1ZTRrxdtuPLCIl7mlUreoKfSIgajnSyY"

type Source struct {
	Store  store.Store
	Client *source.HTTPClient
	// Base is the sheet URL prefix; tabs are discovered from Base+"/htmlview".
	Base string
	Now  func() time.Time
}

func (s *Source) Name() string { return "p0itw" }

func (s *Source) Fetch(ctx context.Context, _ time.Time) error {
	return source.Run(ctx, s.Store, s.Name(), s.fetch)
}

var (
	gidRe = regexp.MustCompile(`gid=(\d+)`)
	cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
)

type row struct{ cve, vendor, product, desc, patched, advisory string }

func (s *Source) base() string {
	if s.Base != "" {
		return strings.TrimRight(s.Base, "/")
	}
	return "https://docs.google.com/spreadsheets/d/" + SheetID
}

func (s *Source) get(ctx context.Context, c *source.HTTPClient, u string) (string, error) {
	resp, err := source.Get(ctx, s.Store, c, u, false, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func (s *Source) fetch(ctx context.Context) (int, error) {
	c := s.Client
	if c == nil {
		c = &source.HTTPClient{}
	}
	page, err := s.get(ctx, c, s.base()+"/htmlview")
	if err != nil {
		return 0, err
	}
	gids := map[string]bool{}
	for _, m := range gidRe.FindAllStringSubmatch(page, -1) {
		gids[m[1]] = true
	}
	var rows []row
	for gid := range gids {
		body, err := s.get(ctx, c, s.base()+"/export?format=csv&gid="+gid)
		if err != nil {
			return 0, err
		}
		r := csv.NewReader(strings.NewReader(body))
		r.FieldsPerRecord = -1
		recs, err := r.ReadAll()
		if err != nil || len(recs) == 0 || len(recs[0]) < 8 || recs[0][0] != "CVE" {
			continue // the intro tab and anything else that is not a data tab
		}
		for _, rec := range recs[1:] {
			if len(rec) < 8 {
				continue
			}
			for _, cve := range cveRe.FindAllString(rec[0], -1) {
				rows = append(rows, row{cve, rec[1], rec[2], rec[4], rec[6], rec[7]})
			}
		}
	}
	if len(rows) == 0 {
		return 0, fmt.Errorf("p0itw: no data tabs found")
	}
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := source.TS(source.Now(s.Now))
	count := 0
	for _, r := range rows {
		if err = s.Store.EnsureCVE(ctx, tx, r.cve, ""); err != nil {
			return 0, err
		}
		link := r.advisory
		if !strings.HasPrefix(link, "https://") {
			link = ""
		}
		changed, err := s.Store.UpsertSignal(ctx, store.Signal{CVEID: r.cve, Source: "p0itw", Kind: "itw", Value: strings.TrimSpace(r.vendor + " " + r.product + ": " + r.desc), URL: link}, now, tx)
		if err != nil {
			return 0, err
		}
		if changed {
			count++
		}
	}
	return count, tx.Commit()
}
