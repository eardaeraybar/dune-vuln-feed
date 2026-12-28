// Package circl imports two known-exploited catalogs from CIRCL's
// Vulnerability-Lookup: ENISA / EU CSIRTs network and CIRCL's own. Entries
// confirmed as exploited become exploited-in-the-wild signals. The instance
// also carries honeypot catalogs (Shadowserver, Previdian, SiberKapan), which
// mostly report attempts; they are left out on purpose.
package circl

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"dune/internal/source"
	"dune/internal/store"
)

const (
	DefaultBase = "https://vulnerability.circl.lu"
	perPage     = 1000
	maxPages    = 10 // two requests are enough today; the site allows 20 a minute
)

// Catalogs maps signal sources to the origin UUID of their catalog.
var Catalogs = []struct{ Source, Origin string }{
	{"enisa", "cce329bf-df49-4c6e-a027-80be2e6483bd"},
	{"circl", "1a89b78e-f703-45f3-bb86-59eb712668bd"},
}

type Source struct {
	Store  store.Store
	Client *source.HTTPClient
	Base   string
	Now    func() time.Time
}

func (s *Source) Name() string { return "circl" }

func (s *Source) Fetch(ctx context.Context, _ time.Time) error {
	return source.Run(ctx, s.Store, s.Name(), s.fetch)
}

type entry struct {
	UUID          string `json:"uuid"`
	Vulnerability struct {
		ID    string   `json:"vulnId"`
		AltID []string `json:"altId"`
	} `json:"vulnerability"`
	GCVE struct {
		Origin string `json:"origin_uuid"`
	} `json:"gcve"`
	Status struct {
		Exploited bool   `json:"exploited"`
		Reason    string `json:"status_reason"`
	} `json:"status"`
	Timestamps struct {
		Asserted string `json:"asserted_at"`
	} `json:"timestamps"`
	Evidence []struct {
		Type string `json:"type"`
	} `json:"evidence"`
}

// cves returns the CVE ids of an entry; some are listed under a GCVE id with
// the CVE as an alias, and some have no CVE at all.
func (e entry) cves() []string {
	var out []string
	for _, id := range append([]string{e.Vulnerability.ID}, e.Vulnerability.AltID...) {
		if id = strings.ToUpper(strings.TrimSpace(id)); store.ValidCVEID(id) {
			out = append(out, id)
		}
	}
	return out
}

var evidenceLabels = map[string]string{
	"csirt_report": "CSIRT report", "vendor_report": "vendor report", "public_report": "public report",
	"incident_response": "incident response", "sinkhole": "sinkhole data",
}

func (e entry) value() string {
	v := "Confirmed exploited"
	if len(e.Timestamps.Asserted) >= 10 {
		v += " " + e.Timestamps.Asserted[:10]
	}
	if len(e.Evidence) > 0 {
		if l := evidenceLabels[e.Evidence[0].Type]; l != "" {
			v += " (" + l + ")"
		}
	}
	return v
}

// catalog reads every entry of one catalog. An incomplete or foreign answer
// is an error, because entries missing from it are treated as withdrawn.
func (s *Source) catalog(ctx context.Context, c *source.HTTPClient, base, origin string) ([]entry, error) {
	var out []entry
	for page := 1; page <= maxPages; page++ {
		q := url.Values{"vulnerability_lookup_origin": {origin}, "per_page": {fmt.Sprint(perPage)}, "page": {fmt.Sprint(page)}}
		resp, err := source.Get(ctx, s.Store, c, base+"/api/kev/?"+q.Encode(), false, nil)
		if err != nil {
			return nil, err
		}
		var body struct {
			Metadata struct {
				Count int `json:"count"`
			} `json:"metadata"`
			Data []entry `json:"data"`
		}
		err = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		for _, e := range body.Data {
			if e.GCVE.Origin != origin {
				return nil, fmt.Errorf("circl: catalog %s: got an entry of catalog %q", origin, e.GCVE.Origin)
			}
		}
		out = append(out, body.Data...)
		if len(out) >= body.Metadata.Count && len(out) > 0 {
			return out, nil
		}
		if len(body.Data) == 0 {
			break
		}
	}
	return nil, fmt.Errorf("circl: catalog %s: incomplete answer (%d entries)", origin, len(out))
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
	lists := make([][]entry, len(Catalogs))
	for i, cat := range Catalogs {
		var err error
		if lists[i], err = s.catalog(ctx, c, base, cat.Origin); err != nil {
			return 0, err
		}
	}
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := source.TS(source.Now(s.Now))
	count := 0
	for i, cat := range Catalogs {
		listed := map[string]bool{}
		for _, e := range lists[i] {
			if !e.Status.Exploited || e.Status.Reason != "confirmed" {
				continue
			}
			for _, cve := range e.cves() {
				if listed[cve] {
					continue
				}
				listed[cve] = true
				if err = s.Store.EnsureCVE(ctx, tx, cve, ""); err != nil {
					return 0, err
				}
				changed, err := s.Store.UpsertSignal(ctx, store.Signal{CVEID: cve, Source: cat.Source, Kind: "itw", Value: e.value(),
					URL: base + "/known-exploited-vulnerabilities-catalog/" + url.PathEscape(e.UUID)}, now, tx)
				if err != nil {
					return 0, err
				}
				if changed {
					count++
				}
			}
		}
		old, err := stored(ctx, tx, cat.Source)
		if err != nil {
			return 0, err
		}
		for _, cve := range old {
			if listed[cve] {
				continue
			}
			if err = s.Store.DeleteSignal(ctx, cve, cat.Source, "itw", tx); err != nil {
				return 0, err
			}
			count++
		}
	}
	return count, tx.Commit()
}

func stored(ctx context.Context, tx *sql.Tx, src string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT cve_id FROM signals WHERE source=? AND kind='itw'`, src)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
