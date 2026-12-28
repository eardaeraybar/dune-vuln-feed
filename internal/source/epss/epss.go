// Package epss imports FIRST's daily compressed score feed.
package epss

import (
	"bufio"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"dune/internal/source"
	"dune/internal/store"
)

const DefaultURL = "https://epss.cyentia.com/epss_scores-current.csv.gz"

type Source struct {
	Store             store.Store
	Client            *source.HTTPClient
	URL               string
	HighRiskThreshold float64
	Now               func() time.Time
	mu                sync.Mutex
}

func (s *Source) Name() string { return "epss" }
func (s *Source) Fetch(ctx context.Context, _ time.Time) error {
	return source.Run(ctx, s.Store, s.Name(), func(runCtx context.Context) (int, error) { return s.fetch(runCtx) })
}
func (s *Source) fetch(ctx context.Context) (_ int, err error) {
	u := s.URL
	if u == "" {
		u = DefaultURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	if s.Client == nil {
		s.Client = &source.HTTPClient{}
	}
	c := s.Client
	s.mu.Unlock()
	resp, err := c.Do(ctx, req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		// Conditional GET: today's file is not published yet. Nothing to do.
		return 0, nil
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("EPSS HTTP status %s", resp.Status)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return 0, fmt.Errorf("EPSS gzip: %w", err)
	}
	defer zr.Close()
	indices := map[string]int{}
	dateFromComment := ""
	br := bufio.NewReader(zr)
	var firstCSVLine string
	for {
		line, readErr := br.ReadString('\n')
		if len(line) == 0 && readErr != nil {
			if readErr == io.EOF {
				return 0, fmt.Errorf("EPSS CSV: missing header")
			}
			return 0, fmt.Errorf("EPSS CSV: %w", readErr)
		}
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			firstCSVLine = line
			break
		}
		for _, field := range strings.Split(strings.TrimPrefix(strings.TrimSpace(line), "#"), ",") {
			kv := strings.SplitN(strings.TrimSpace(field), ":", 2)
			if len(kv) == 2 && strings.TrimSpace(kv[0]) == "score_date" {
				dateFromComment = strings.TrimSpace(kv[1])
				if len(dateFromComment) >= len("2006-01-02") {
					dateFromComment = dateFromComment[:len("2006-01-02")]
				}
			}
		}
		if readErr != nil && readErr != io.EOF {
			return 0, fmt.Errorf("EPSS CSV: %w", readErr)
		}
	}
	cr := csv.NewReader(io.MultiReader(strings.NewReader(firstCSVLine), br))
	cr.FieldsPerRecord = -1
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	count := 0
	for {
		row, readErr := cr.Read()
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return 0, fmt.Errorf("EPSS CSV: %w", readErr)
		}
		if len(row) == 0 {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(row[0]), "#") {
			continue
		}
		if len(indices) == 0 {
			for i, h := range row {
				indices[strings.ToLower(strings.TrimSpace(h))] = i
			}
			if _, ok := indices["cve"]; !ok {
				continue
			}
			continue
		}
		get := func(k string) string {
			i, ok := indices[k]
			if !ok || i >= len(row) {
				return ""
			}
			return strings.TrimSpace(row[i])
		}
		id := get("cve")
		score, e := strconv.ParseFloat(get("epss"), 64)
		if e != nil || id == "" || score < 0 || score > 1 {
			continue
		}
		var percentile *float64
		if p, e := strconv.ParseFloat(get("percentile"), 64); e == nil {
			percentile = &p
		}
		date := dateFromComment
		if date == "" {
			date = get("date")
		}
		if date == "" {
			now := time.Now
			if s.Now != nil {
				now = s.Now
			}
			date = now().UTC().Format("2006-01-02")
		}
		threshold := s.HighRiskThreshold
		if threshold == 0 {
			threshold = .50
		}
		if score >= threshold {
			if e = s.Store.EnsureCVE(ctx, tx, id, ""); e != nil {
				return 0, e
			}
		} else {
			var exists int
			e = tx.QueryRowContext(ctx, "SELECT 1 FROM cves WHERE id=?", id).Scan(&exists)
			if e != nil {
				if e == sql.ErrNoRows {
					continue
				}
				return 0, e
			}
		}
		_, e = s.Store.InsertEPSS(ctx, store.EPSS{CVEID: id, Score: score, Percentile: percentile, Date: date}, tx)
		if e != nil {
			return 0, e
		}
		count++
	}
	return count, tx.Commit()
}
