// Package metasploit imports Metasploit's modules_metadata_base.json: exploit
// modules become EXP (weaponised), auxiliary modules PoC.
package metasploit

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"dune/internal/source"
	"dune/internal/store"
)

const DefaultURL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"

type Source struct {
	Store  store.Store
	Client *source.HTTPClient
	URL    string
	Now    func() time.Time
}

func (s *Source) Name() string { return "metasploit" }

func (s *Source) Fetch(ctx context.Context, _ time.Time) error {
	return source.Run(ctx, s.Store, s.Name(), s.fetch)
}

type module struct {
	FullName   string   `json:"fullname"`
	Type       string   `json:"type"`
	Path       string   `json:"path"`
	References []string `json:"references"`
}

func (s *Source) fetch(ctx context.Context) (int, error) {
	u := s.URL
	if u == "" {
		u = DefaultURL
	}
	c := s.Client
	if c == nil {
		c = &source.HTTPClient{MaxBody: 128 << 20}
	}
	known, err := source.KnownCVERuns(ctx, s.Store.DB)
	if err != nil {
		return 0, err
	}
	lastScan, err := source.LastScan(ctx, s.Store.DB, s.Name())
	if err != nil {
		return 0, err
	}
	resp, err := source.Get(ctx, s.Store, c, u, false, nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	var mods map[string]module
	if err = json.NewDecoder(resp.Body).Decode(&mods); err != nil {
		return 0, err
	}
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := source.TS(source.Now(s.Now))
	// Modules seen by earlier scans. An empty table (first scan, or the first
	// one after this table was added) seeds it: every module counts as seen.
	seen := map[string]bool{}
	rows, err := tx.QueryContext(ctx, "SELECT fullname FROM metasploit_modules")
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var n string
		if err = rows.Scan(&n); err != nil {
			rows.Close()
			return 0, err
		}
		seen[n] = true
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	seeding := len(seen) == 0
	count := 0
	for key, m := range mods {
		name := m.FullName
		if name == "" {
			name = key
		}
		oldModule := seeding || seen[name]
		if !seen[name] {
			if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO metasploit_modules(fullname,first_seen) VALUES(?,?)", name, now); err != nil {
				return 0, err
			}
		}
		kind := ""
		switch m.Type {
		case "exploit":
			kind = "exp"
		case "auxiliary":
			kind = "poc"
		default:
			continue
		}
		link := "https://github.com/rapid7/metasploit-framework/blob/master" + m.Path
		if m.Path == "" {
			link = "https://github.com/rapid7/metasploit-framework/tree/master/modules/" + strings.TrimPrefix(m.FullName, "/")
		}
		for _, ref := range m.References {
			cve := strings.ToUpper(strings.TrimSpace(ref))
			if !strings.HasPrefix(cve, "CVE-") || !isKnown(known, cve) {
				continue
			}
			added, err := s.Store.UpsertExploit(ctx, store.Exploit{CVEID: cve, Kind: kind, Source: "metasploit", URL: link, FirstSeen: now}, tx)
			if err != nil {
				return 0, err
			}
			if added {
				count++
				// A CVE added since the last scan is matched for the first
				// time, or an old module was re-tagged with this CVE: old
				// news either way, not a new publication.
				if known[cve] >= lastScan || oldModule {
					if err = s.Store.MarkBaseline(ctx, tx, cve, "metasploit"); err != nil {
						return 0, err
					}
				}
			}
		}
	}
	if err = source.MarkScanned(ctx, tx, s.Name()); err != nil {
		return 0, err
	}
	return count, tx.Commit()
}

func isKnown(known map[string]int64, id string) bool {
	_, ok := known[id]
	return ok
}
