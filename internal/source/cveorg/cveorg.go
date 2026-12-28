// Package cveorg reads CVE records from CVEProject/cvelistV5: CNA data fills
// CVEs NVD has not described yet, and the CISA ADP container (Vulnrichment)
// gives SSVC decisions. New and updated records come from cves/deltaLog.json.
package cveorg

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"dune/internal/source"
	"dune/internal/source/nvd"
	"dune/internal/store"
)

const (
	DefaultDeltaURL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
	cursorKey       = "cveorg_delta_fetch_time"
)

type Source struct {
	Store    store.Store
	Client   *source.HTTPClient
	DeltaURL string
	// Limit caps records read per run (default 3000); the cursor only moves
	// past fully processed delta batches.
	Limit int
	// BackfillLimit caps SSVC lookups for known high-risk CVEs per run
	// (default 300, negative disables).
	BackfillLimit int
	// CNABackfillLimit caps record reads per run for CVEs that have no vendor
	// from NVD and whose CVE.org record was never read (default 1000, newest
	// first; negative disables).
	CNABackfillLimit int
	Now              func() time.Time
}

func (s *Source) Name() string { return "cveorg" }

func (s *Source) Fetch(ctx context.Context, _ time.Time) error {
	return source.Run(ctx, s.Store, s.Name(), s.fetch)
}

type change struct {
	CVEID      string `json:"cveId"`
	GithubLink string `json:"githubLink"`
}

type delta struct {
	FetchTime string   `json:"fetchTime"`
	New       []change `json:"new"`
	Updated   []change `json:"updated"`
}

// Record is the subset of CVE JSON 5.x that Dune uses.
type Record struct {
	Metadata struct {
		ID            string `json:"cveId"`
		State         string `json:"state"`
		DatePublished string `json:"datePublished"`
		DateUpdated   string `json:"dateUpdated"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA container   `json:"cna"`
		ADP []container `json:"adp"`
	} `json:"containers"`
}

type container struct {
	Provider struct {
		ShortName string `json:"shortName"`
	} `json:"providerMetadata"`
	Title        string `json:"title"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Affected []struct {
		Vendor  string `json:"vendor"`
		Product string `json:"product"`
	} `json:"affected"`
	Metrics []map[string]json.RawMessage `json:"metrics"`
	Problem []struct {
		Descriptions []struct {
			CWE string `json:"cweId"`
		} `json:"descriptions"`
	} `json:"problemTypes"`
	References []struct {
		URL  string   `json:"url"`
		Tags []string `json:"tags"`
	} `json:"references"`
}

type cvss struct {
	BaseScore    float64 `json:"baseScore"`
	VectorString string  `json:"vectorString"`
	BaseSeverity string  `json:"baseSeverity"`
	Version      string  `json:"version"`
}

type ssvcOther struct {
	Type    string `json:"type"`
	Content struct {
		Options []map[string]string `json:"options"`
	} `json:"content"`
}

// SSVC is the CISA Coordinator decision.
type SSVC struct {
	Exploitation    string `json:"exploitation,omitempty"`
	Automatable     string `json:"automatable,omitempty"`
	TechnicalImpact string `json:"technical_impact,omitempty"`
}

func norm(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || v == "n/a" || v == "unknown" {
		return ""
	}
	return strings.Join(strings.Fields(v), "_")
}

func firstCVSS(metrics []map[string]json.RawMessage) *cvss {
	for _, key := range []string{"cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"} {
		for _, m := range metrics {
			if raw, ok := m[key]; ok {
				var c cvss
				if json.Unmarshal(raw, &c) == nil && c.BaseScore > 0 {
					if c.Version == "" {
						c.Version = strings.ReplaceAll(strings.TrimPrefix(key, "cvssV"), "_", ".")
					}
					return &c
				}
			}
		}
	}
	return nil
}

// Parse converts a record to CVE fields and the CISA SSVC decision (if any).
func Parse(r Record) (store.CVE, *SSVC, *cvss) {
	cna := r.Containers.CNA
	c := store.CVE{ID: r.Metadata.ID, Published: r.Metadata.DatePublished, LastModified: r.Metadata.DateUpdated}
	for _, d := range cna.Descriptions {
		if strings.HasPrefix(strings.ToLower(d.Lang), "en") {
			c.Description = strings.TrimSpace(d.Value)
			break
		}
	}
	c.Title = strings.TrimSpace(cna.Title)
	seenV, seenP := map[string]bool{}, map[string]bool{}
	for _, a := range cna.Affected {
		if v := norm(a.Vendor); v != "" && !seenV[v] {
			seenV[v] = true
			c.Vendors = append(c.Vendors, v)
		}
		if p := norm(a.Product); p != "" && !seenP[p] {
			seenP[p] = true
			c.Products = append(c.Products, p)
		}
	}
	for _, p := range cna.Problem {
		for _, d := range p.Descriptions {
			if strings.HasPrefix(d.CWE, "CWE-") {
				c.CWE = append(c.CWE, d.CWE)
			}
		}
	}
	for _, ref := range cna.References {
		if strings.HasPrefix(ref.URL, "http") {
			c.References = append(c.References, store.Reference{URL: ref.URL, Tags: ref.Tags})
		}
	}
	score := firstCVSS(cna.Metrics)
	var decision *SSVC
	for _, adp := range r.Containers.ADP {
		if adp.Provider.ShortName != "CISA-ADP" {
			continue
		}
		if score == nil {
			score = firstCVSS(adp.Metrics)
		}
		for _, m := range adp.Metrics {
			raw, ok := m["other"]
			if !ok {
				continue
			}
			var o ssvcOther
			if json.Unmarshal(raw, &o) != nil || o.Type != "ssvc" {
				continue
			}
			decision = &SSVC{}
			for _, opt := range o.Content.Options {
				for k, v := range opt {
					switch strings.ToLower(k) {
					case "exploitation":
						decision.Exploitation = strings.ToLower(v)
					case "automatable":
						decision.Automatable = strings.ToLower(v)
					case "technical impact":
						decision.TechnicalImpact = strings.ToLower(v)
					}
				}
			}
		}
	}
	if score != nil {
		v := score.BaseScore
		c.CVSSScore, c.CVSSVector, c.CVSSVersion, c.Severity = &v, score.VectorString, score.Version, score.BaseSeverity
	}
	if c.Title == "" && c.Description != "" {
		c.Title = nvd.MakeTitle(c.Description)
	}
	return c, decision, score
}

func (s *Source) fetch(ctx context.Context) (int, error) {
	c := s.Client
	if c == nil {
		c = &source.HTTPClient{}
	}
	u := s.DeltaURL
	if u == "" {
		u = DefaultDeltaURL
	}
	resp, err := source.Get(ctx, s.Store, c, u, false, nil)
	if err != nil {
		return 0, err
	}
	var log []delta
	err = json.NewDecoder(resp.Body).Decode(&log)
	resp.Body.Close()
	if err != nil {
		return 0, err
	}
	sort.Slice(log, func(i, j int) bool { return log[i].FetchTime < log[j].FetchTime })
	cursor := source.State(ctx, s.Store.DB, cursorKey)
	if cursor == "" {
		// First run: NVD backfill already covers history; start one day back.
		cursor = source.TS(source.Now(s.Now).Add(-24 * time.Hour))
	}
	limit := s.Limit
	if limit <= 0 {
		limit = 3000
	}
	count := 0
	for _, d := range log {
		if d.FetchTime <= cursor {
			continue
		}
		batch := append(append([]change{}, d.New...), d.Updated...)
		if count+len(batch) > limit && count > 0 {
			break // next run continues from the last finished batch
		}
		records := make([]Record, 0, len(batch))
		for _, ch := range batch {
			if !store.ValidCVEID(ch.CVEID) || !strings.HasPrefix(ch.GithubLink, "https://raw.githubusercontent.com/CVEProject/cvelistV5/") {
				continue
			}
			r, err := s.record(ctx, c, ch.GithubLink)
			if err != nil {
				return count, fmt.Errorf("%s: %w", ch.CVEID, err)
			}
			records = append(records, r)
		}
		if err = s.store(ctx, records, d.FetchTime, false); err != nil {
			return count, err
		}
		count += len(records)
	}
	n, err := s.backfillSSVC(ctx, c)
	count += n
	if err != nil {
		return count, err
	}
	n, err = s.backfillCNA(ctx, c)
	return count + n, err
}

// backfillCNA reads the CVE.org record of CVEs NVD has not mapped to a
// vendor yet, so they get the CNA's vendors and products. A record that is
// missing (HTTP 404) is marked read; other errors stop the run and are
// retried next time.
func (s *Source) backfillCNA(ctx context.Context, c *source.HTTPClient) (int, error) {
	limit := s.CNABackfillLimit
	if limit == 0 {
		limit = 1000
	}
	if limit < 0 {
		return 0, nil
	}
	rows, err := s.Store.DB.QueryContext(ctx, `SELECT id FROM cves WHERE cna_checked IS NULL AND vendors='[]' AND rejected=0 ORDER BY published DESC LIMIT ?`, limit)
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil && store.ValidCVEID(id) {
			ids = append(ids, id)
		}
	}
	rows.Close()
	var records []Record
	done := 0
	flush := func() error {
		if len(records) == 0 {
			return nil
		}
		err := s.store(ctx, records, "", true)
		done += len(records)
		records = records[:0]
		return err
	}
	for _, id := range ids {
		r, err := s.record(ctx, c, RecordURL(id))
		if err != nil {
			if !source.IsNotFound(err) {
				if ferr := flush(); ferr != nil {
					return done, ferr
				}
				return done, fmt.Errorf("%s: %w", id, err)
			}
			r = Record{}
			r.Metadata.ID = id
			r.Metadata.State = "MISSING"
		}
		records = append(records, r)
		if len(records) == 200 {
			if err = flush(); err != nil {
				return done, err
			}
		}
	}
	return done, flush()
}

// RecordURL is the raw GitHub URL of a CVE record in cvelistV5.
func RecordURL(id string) string {
	parts := strings.Split(id, "-")
	num := parts[2]
	bucket := "0xxx"
	if len(num) > 3 {
		bucket = strings.TrimLeft(num[:len(num)-3], "0") + "xxx"
		if bucket == "xxx" {
			bucket = "0xxx"
		}
	}
	return "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/" + parts[1] + "/" + bucket + "/" + id + ".json"
}

// backfillSSVC reads records for high-risk CVEs that have never been checked
// for a CISA SSVC decision (at most BackfillLimit per run, default 300).
func (s *Source) backfillSSVC(ctx context.Context, c *source.HTTPClient) (int, error) {
	limit := s.BackfillLimit
	if limit == 0 {
		limit = 300
	}
	if limit < 0 {
		return 0, nil
	}
	rows, err := s.Store.DB.QueryContext(ctx, `SELECT r.cve_id FROM risk r WHERE r.is_high_risk=1 AND NOT EXISTS(SELECT 1 FROM signals g WHERE g.cve_id=r.cve_id AND g.source='vulnrichment' AND g.kind='ssvc') ORDER BY r.since DESC LIMIT ?`, limit)
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	var records []Record
	for _, id := range ids {
		r, err := s.record(ctx, c, RecordURL(id))
		if err != nil {
			// Missing records (404) are marked checked so they are not retried every run.
			r = Record{}
			r.Metadata.ID = id
			r.Metadata.State = "MISSING"
		}
		records = append(records, r)
	}
	if len(records) == 0 {
		return 0, nil
	}
	return len(records), s.store(ctx, records, "", true)
}

func (s *Source) record(ctx context.Context, c *source.HTTPClient, link string) (Record, error) {
	var r Record
	resp, err := source.Get(ctx, s.Store, c, link, false, nil)
	if err != nil {
		return r, err
	}
	defer resp.Body.Close()
	err = json.NewDecoder(resp.Body).Decode(&r)
	return r, err
}

// store writes records. backfill marks them as a first look (see
// Store.MarkBaseline): a backfill reads records of CVEs that may be years old,
// and CISA's long-standing "exploitation: active" decision found that way is
// not news, so it must not notify as "exploited in the wild".
func (s *Source) store(ctx context.Context, records []Record, fetchTime string, backfill bool) error {
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := source.TS(source.Now(s.Now))
	for _, r := range records {
		id := r.Metadata.ID
		if r.Metadata.State == "REJECTED" {
			if _, err = tx.ExecContext(ctx, `UPDATE cves SET rejected=1 WHERE id=?`, id); err != nil {
				return err
			}
			continue
		}
		if backfill {
			if err = s.Store.EnsureCVE(ctx, tx, id, ""); err != nil {
				return err
			}
			if err = s.Store.MarkBaseline(ctx, tx, id, "vulnrichment"); err != nil {
				return err
			}
		}
		var decision *SSVC
		if r.Metadata.State != "MISSING" {
			var cve store.CVE
			cve, decision, _ = Parse(r)
			if _, err = s.Store.FillFromCNA(ctx, cve, tx); err != nil {
				return err
			}
			if err = s.Store.SetCNAAffected(ctx, id, cve.Vendors, cve.Products, now, tx); err != nil {
				return err
			}
		} else if _, err = tx.ExecContext(ctx, `UPDATE cves SET cna_checked=? WHERE id=?`, now, id); err != nil {
			return err
		}
		if decision == nil {
			decision = &SSVC{} // recorded as checked, shown as "no decision"
		}
		b, _ := json.Marshal(decision)
		link := "https://www.cve.org/CVERecord?id=" + id
		if _, err = s.Store.UpsertSignal(ctx, store.Signal{CVEID: id, Source: "vulnrichment", Kind: "ssvc", Value: string(b), URL: link}, now, tx); err != nil {
			return err
		}
		switch decision.Exploitation {
		case "active":
			_, err = s.Store.UpsertSignal(ctx, store.Signal{CVEID: id, Source: "vulnrichment", Kind: "itw", Value: "SSVC Exploitation: active", URL: link}, now, tx)
		case "poc":
			if err = s.Store.DeleteSignal(ctx, id, "vulnrichment", "itw", tx); err == nil {
				_, err = s.Store.UpsertSignal(ctx, store.Signal{CVEID: id, Source: "vulnrichment", Kind: "poc_hint", Value: "SSVC Exploitation: poc", URL: link}, now, tx)
			}
		default:
			if err = s.Store.DeleteSignal(ctx, id, "vulnrichment", "itw", tx); err == nil {
				err = s.Store.DeleteSignal(ctx, id, "vulnrichment", "poc_hint", tx)
			}
		}
		if err != nil {
			return err
		}
	}
	if fetchTime != "" {
		if err = source.SetState(ctx, tx, cursorKey, fetchTime); err != nil {
			return err
		}
	}
	return tx.Commit()
}
