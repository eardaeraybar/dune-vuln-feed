package epss

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"strconv"
	"strings"
	"time"

	"dune/internal/source"
	"dune/internal/store"
)

// History backfills past daily EPSS files (epss_scores-YYYY-MM-DD.csv.gz) for
// CVEs already in the database, so the 7-day jump rule has data from day one.
// Rows are written without touching CVEs: old dates never create events.
type History struct {
	Store  store.Store
	Client *source.HTTPClient
	// URLPattern has one %s for the date (default FIRST's archive).
	URLPattern string
	Days       int // default 14
	Now        func() time.Time
}

const HistoryPattern = "https://epss.cyentia.com/epss_scores-%s.csv.gz"

func (h *History) Name() string { return "epsshistory" }

func (h *History) Fetch(ctx context.Context, _ time.Time) error {
	return source.Run(ctx, h.Store, h.Name(), h.fetch)
}

func (h *History) fetch(ctx context.Context) (int, error) {
	c := h.Client
	if c == nil {
		c = &source.HTTPClient{MaxBody: 256 << 20}
	}
	pattern := h.URLPattern
	if pattern == "" {
		pattern = HistoryPattern
	}
	days := h.Days
	if days <= 0 {
		days = 14
	}
	known, err := source.KnownCVEs(ctx, h.Store.DB)
	if err != nil {
		return 0, err
	}
	today := source.Now(h.Now).Truncate(24 * time.Hour)
	total := 0
	for i := days; i >= 1; i-- {
		date := today.AddDate(0, 0, -i).Format("2006-01-02")
		key := "epss_history_" + date
		if source.State(ctx, h.Store.DB, key) != "" {
			continue
		}
		n, err := h.day(ctx, c, strings.Replace(pattern, "%s", date, 1), date, key, known)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

func (h *History) day(ctx context.Context, c *source.HTTPClient, u, date, key string, known map[string]bool) (int, error) {
	resp, err := source.Get(ctx, h.Store, c, u, false, nil)
	if err != nil {
		return 0, err
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return 0, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	defer zr.Close()
	tx, err := h.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO epss(cve_id,score,percentile,date) VALUES(?,?,?,?)`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	sc := bufio.NewScanner(zr)
	n := 0
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "cve,") {
			continue
		}
		f := strings.Split(line, ",")
		if len(f) < 3 || !known[f[0]] {
			continue
		}
		score, err1 := strconv.ParseFloat(f[1], 64)
		pct, err2 := strconv.ParseFloat(f[2], 64)
		if err1 != nil || err2 != nil {
			continue
		}
		if _, err = stmt.ExecContext(ctx, f[0], score, pct, date); err != nil {
			return 0, err
		}
		n++
	}
	if err = sc.Err(); err != nil {
		return 0, err
	}
	if err = source.SetState(ctx, tx, key, "done"); err != nil {
		return 0, err
	}
	return n, tx.Commit()
}
