package osv

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"dune/internal/source"
	"dune/internal/store"
)

// LanguageEcosystems are backfilled by default (the ones lockfiles use).
var LanguageEcosystems = []string{"npm", "PyPI", "Go", "Maven", "crates.io", "NuGet", "Packagist", "RubyGems", "Pub", "Hex", "GitHub Actions"}

// Backfill loads the full per-ecosystem dump (<eco>/all.zip) once, so CVEs
// older than the incremental window get affected packages too. Each archive
// is downloaded to a temp file before any write transaction is opened.
func (s *Source) Backfill(ctx context.Context, ecosystems []string, logf func(string, ...any)) (int, error) {
	if len(ecosystems) == 0 {
		ecosystems = LanguageEcosystems
	}
	base := s.Base
	if base == "" {
		base = DefaultBase
	}
	c := s.Client
	if c == nil {
		c = &source.HTTPClient{MaxBody: 4 << 30, Client: &http.Client{Timeout: 30 * time.Minute}}
	}
	known, err := source.KnownCVEs(ctx, s.Store.DB)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, eco := range ecosystems {
		n, err := s.backfillOne(ctx, c, base, eco, known)
		if err != nil {
			return total, fmt.Errorf("%s: %w", eco, err)
		}
		logf("osv backfill %s: %d records for tracked CVEs", eco, n)
		total += n
	}
	return total, nil
}

func (s *Source) backfillOne(ctx context.Context, c *source.HTTPClient, base, eco string, known map[string]bool) (int, error) {
	resp, err := source.Get(ctx, s.Store, c, base+"/"+url.PathEscape(eco)+"/all.zip", false, nil)
	if err != nil {
		return 0, err
	}
	f, err := os.CreateTemp("", "osv-*.zip")
	if err != nil {
		resp.Body.Close()
		return 0, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	size, err := io.Copy(f, io.LimitReader(resp.Body, 4<<30))
	resp.Body.Close()
	if err != nil {
		return 0, err
	}
	zr, err := zip.NewReader(f, size)
	if err != nil {
		return 0, err
	}
	type rec struct {
		cve  string
		v    Vuln
		rows []store.Affected
	}
	var recs []rec
	var all []Vuln
	for _, zf := range zr.File {
		if !strings.HasSuffix(zf.Name, ".json") || strings.HasPrefix(zf.Name, "MAL-") || zf.UncompressedSize64 > 8<<20 {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return 0, err
		}
		var v Vuln
		err = json.NewDecoder(rc).Decode(&v)
		rc.Close()
		if err != nil {
			continue
		}
		if len(v.CVEs()) > 0 {
			all = append(all, v)
		}
	}
	if err = ctx.Err(); err != nil {
		return 0, err
	}
	now := source.TS(source.Now(s.Now))
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	for _, v := range all {
		if err = s.track(ctx, tx, v, known); err != nil {
			tx.Rollback()
			return 0, err
		}
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	for _, v := range all {
		for _, cve := range v.CVEs() {
			if known[cve] {
				recs = append(recs, rec{cve, v, v.Rows()})
			}
		}
	}
	// Write in chunks so the shared connection is released between them.
	for start := 0; start < len(recs); start += 500 {
		tx, err := s.Store.DB.BeginTx(ctx, nil)
		if err != nil {
			return 0, err
		}
		for _, r := range recs[start:min(start+500, len(recs))] {
			if err = s.save(ctx, tx, r.v, r.rows, r.cve, now); err != nil {
				tx.Rollback()
				return 0, err
			}
		}
		if err = tx.Commit(); err != nil {
			return 0, err
		}
	}
	return len(recs), nil
}
