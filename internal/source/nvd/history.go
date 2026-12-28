package nvd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"dune/internal/source"
	"dune/internal/store"
)

const HistoryURL = "https://services.nvd.nist.gov/rest/json/cvehistory/2.0"

// History imports NVD change history for known CVEs into cve_history (shown
// on the CVE timeline). It shares the NVD client, key and backoff.
type History struct {
	NVD     *Source
	BaseURL string
}

func (h *History) Name() string { return "nvdhistory" }

func (h *History) Fetch(ctx context.Context, _ time.Time) error {
	return source.Run(ctx, h.NVD.Store, h.Name(), h.fetch)
}

type historyPage struct {
	TotalResults int `json:"totalResults"`
	Changes      []struct {
		Change struct {
			CVEID            string            `json:"cveId"`
			EventName        string            `json:"eventName"`
			ChangeID         string            `json:"cveChangeId"`
			SourceIdentifier string            `json:"sourceIdentifier"`
			Created          string            `json:"created"`
			Details          []json.RawMessage `json:"details"`
		} `json:"change"`
	} `json:"cveChanges"`
}

const historyCursor = "nvdhistory_until"

func (h *History) fetch(ctx context.Context) (int, error) {
	st := h.NVD.Store
	base := h.BaseURL
	if base == "" {
		base = HistoryURL
	}
	now := source.Now(h.NVD.Now)
	start := now.Add(-24 * time.Hour)
	if v := source.State(ctx, st.DB, historyCursor); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil && t.After(now.AddDate(0, 0, -100)) {
			start = t
		}
	}
	known, err := source.KnownCVEs(ctx, st.DB)
	if err != nil {
		return 0, err
	}
	count, index := 0, 0
	format := "2006-01-02T15:04:05.000Z"
	type row struct{ id, cve, event, src, created, details string }
	var rows []row
	for {
		q := url.Values{"changeStartDate": {start.UTC().Format(format)}, "changeEndDate": {now.UTC().Format(format)}, "resultsPerPage": {"5000"}, "startIndex": {fmt.Sprint(index)}}
		resp, err := h.NVD.do(ctx, base+"?"+q.Encode())
		if err != nil {
			return count, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return count, fmt.Errorf("NVD history HTTP %s", resp.Status)
		}
		var p historyPage
		err = json.NewDecoder(resp.Body).Decode(&p)
		resp.Body.Close()
		if err != nil {
			return count, err
		}
		for _, c := range p.Changes {
			ch := c.Change
			if !known[ch.CVEID] || ch.ChangeID == "" {
				continue
			}
			details, _ := json.Marshal(ch.Details)
			rows = append(rows, row{ch.ChangeID, ch.CVEID, ch.EventName, ch.SourceIdentifier, ch.Created, string(details)})
		}
		index += len(p.Changes)
		if len(p.Changes) == 0 || index >= p.TotalResults {
			break
		}
		if err = h.NVD.waitRate(ctx); err != nil {
			return count, err
		}
	}
	// Network is done; write in one short transaction (the DB has one connection).
	tx, err := st.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	for _, r := range rows {
		res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO cve_history(change_id,cve_id,event_name,source_identifier,created,details) VALUES(?,?,?,?,?,?)`, r.id, r.cve, r.event, r.src, r.created, r.details)
		if err != nil {
			return count, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			count++
		}
	}
	if err = source.SetState(ctx, tx, historyCursor, now.Format(time.RFC3339)); err != nil {
		return count, err
	}
	return count, tx.Commit()
}

// HistoryEntry is one NVD change for display.
type HistoryEntry struct {
	EventName, Source, Created string
	Summary                    string
}

// ListHistory returns a CVE's NVD changes, newest first.
func ListHistory(ctx context.Context, st store.Store, id string) ([]HistoryEntry, error) {
	rows, err := st.DB.QueryContext(ctx, `SELECT event_name,source_identifier,created,details FROM cve_history WHERE cve_id=? ORDER BY created DESC LIMIT 50`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HistoryEntry
	for rows.Next() {
		var e HistoryEntry
		var details string
		if err = rows.Scan(&e.EventName, &e.Source, &e.Created, &details); err != nil {
			return nil, err
		}
		var ds []struct{ Action, Type string }
		_ = json.Unmarshal([]byte(details), &ds)
		seen := map[string]bool{}
		var parts []string
		for _, d := range ds {
			k := strings.TrimSpace(d.Action + " " + d.Type)
			if k != "" && !seen[k] && len(parts) < 4 {
				seen[k] = true
				parts = append(parts, k)
			}
		}
		e.Summary = strings.Join(parts, "; ")
		out = append(out, e)
	}
	return out, rows.Err()
}
