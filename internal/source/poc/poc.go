// Package poc imports the nomi-sec PoC repository archive.
package poc

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"dune/internal/source"
	"dune/internal/store"
)

const DefaultArchiveURL = "https://codeload.github.com/nomi-sec/PoC-in-GitHub/tar.gz/refs/heads/master"
const MaxArchiveBody = 128 << 20

type Source struct {
	Store             store.Store
	Client            *source.HTTPClient
	BaseURL, LocalDir string
	Now               func() time.Time
	mu                sync.Mutex
}

func (s *Source) Name() string { return "poc" }

type repo struct {
	URL         string   `json:"html_url"`
	Name        string   `json:"name"`
	Link        string   `json:"url"`
	Description string   `json:"description"`
	Topics      []string `json:"topics"`
	CreatedAt   string   `json:"created_at"`
	PushedAt    string   `json:"pushed_at"`
}

// recentWindow is how long after its creation or last push a repo that is
// new to us still counts as a new publication.
const recentWindow = 30 * 24 * time.Hour

// old reports whether the repo was created before the window and has had no
// push since. A recent push keeps it news: a repo is often created before
// disclosure, and collections gain exploits over time. Without a usable
// creation date the repo counts as new.
func (r repo) old(now time.Time) bool {
	cut := now.Add(-recentWindow)
	created, err := time.Parse(time.RFC3339, r.CreatedAt)
	if err != nil || !created.Before(cut) {
		return false
	}
	pushed, err := time.Parse(time.RFC3339, r.PushedAt)
	return err != nil || pushed.Before(cut)
}

func (s *Source) client() *source.HTTPClient {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Client == nil {
		s.Client = &source.HTTPClient{MaxBody: MaxArchiveBody}
	}
	return s.Client
}
func (s *Source) Fetch(ctx context.Context, _ time.Time) error {
	return source.Run(ctx, s.Store, s.Name(), func(runCtx context.Context) (int, error) { return s.fetch(runCtx) })
}
func (s *Source) fetch(ctx context.Context) (int, error) {
	known, err := source.KnownCVERuns(ctx, s.Store.DB)
	if err != nil {
		return 0, err
	}
	lastScan, err := source.LastScan(ctx, s.Store.DB, s.Name())
	if err != nil {
		return 0, err
	}
	wanted := map[string]bool{}
	for id := range known {
		if store.ValidCVEID(id) {
			wanted[id] = true
		}
	}
	entries := map[string][]byte{}
	if s.LocalDir != "" {
		for id := range wanted {
			b, e := os.ReadFile(filepath.Join(s.LocalDir, id[:8], id+".json"))
			if e == nil {
				entries[id] = b
			} else if !os.IsNotExist(e) {
				return 0, e
			}
		}
	} else {
		u := s.BaseURL
		if u == "" {
			u = DefaultArchiveURL
		}
		var etag, mod string
		_ = s.Store.DB.QueryRowContext(ctx, "SELECT COALESCE(etag,''),COALESCE(last_modified,'') FROM http_cache WHERE url=?", u).Scan(&etag, &mod)
		// Rows stored before grading (migration 022) have grade ''. Download
		// the archive even if unchanged so the first scan grades them all.
		var ungraded bool
		if e := s.Store.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM exploits WHERE source='github' AND kind='poc' AND grade='')`).Scan(&ungraded); e != nil {
			return 0, e
		}
		if ungraded {
			etag, mod = "", ""
		}
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if e != nil {
			return 0, e
		}
		c := s.client()
		c.SetValidators(u, etag, mod)
		resp, e := c.Do(ctx, req)
		if e != nil {
			return 0, e
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotModified {
			return 0, nil
		}
		if resp.StatusCode != http.StatusOK {
			return 0, fmt.Errorf("PoC archive HTTP status %s", resp.Status)
		}
		gz, e := gzip.NewReader(resp.Body)
		if e != nil {
			return 0, fmt.Errorf("PoC archive gzip: %w", e)
		}
		tr := tar.NewReader(gz)
		for {
			h, e := tr.Next()
			if e == io.EOF {
				break
			}
			if e != nil {
				gz.Close()
				return 0, fmt.Errorf("PoC archive tar: %w", e)
			}
			if h.Typeflag != tar.TypeReg || h.Size < 0 || h.Size > 4<<20 {
				continue
			}
			parts := strings.Split(strings.TrimPrefix(h.Name, "./"), "/")
			if len(parts) < 3 {
				continue
			}
			file := parts[len(parts)-1]
			if !strings.HasSuffix(file, ".json") {
				continue
			}
			id := strings.TrimSuffix(file, ".json")
			if wanted[id] && store.ValidCVEID(id) {
				b, e := io.ReadAll(io.LimitReader(tr, 4<<20+1))
				if e != nil {
					gz.Close()
					return 0, e
				}
				if len(b) <= 4<<20 {
					entries[id] = b
				}
			}
		}
		if e = gz.Close(); e != nil {
			return 0, e
		}
		tx, e := s.Store.DB.BeginTx(ctx, nil)
		if e != nil {
			return 0, e
		}
		_, e = tx.ExecContext(ctx, `INSERT INTO http_cache(url,etag,last_modified) VALUES(?,?,?) ON CONFLICT(url) DO UPDATE SET etag=excluded.etag,last_modified=excluded.last_modified`, u, nullStr(resp.Header.Get("ETag")), nullStr(resp.Header.Get("Last-Modified")))
		if e == nil {
			e = tx.Commit()
		} else {
			tx.Rollback()
		}
		if e != nil {
			return 0, e
		}
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	nowT := now().UTC()
	seen := nowT.Format(time.RFC3339)
	count := 0
	for id, data := range entries {
		var repos []repo
		if e := json.Unmarshal(data, &repos); e != nil {
			log.Printf("poc: skipping malformed JSON for %s", id)
			continue
		}
		tx, e := s.Store.DB.BeginTx(ctx, nil)
		if e != nil {
			return 0, e
		}
		added, fresh := false, false
		for _, r := range repos {
			u := r.URL
			if u == "" {
				u = r.Link
			}
			if u == "" {
				continue
			}
			var ok bool
			name := r.Name
			if name == "" {
				name = u[strings.LastIndex(strings.TrimSuffix(u, "/"), "/")+1:]
			}
			kind, grade := Classify(id, name, r.Description, r.Topics)
			if ok, e = s.Store.UpsertRepo(ctx, store.Exploit{CVEID: id, Kind: kind, Grade: grade, Source: "github", URL: u, FirstSeen: seen, Published: r.CreatedAt, Description: shortText(r.Description)}, tx); e != nil {
				break
			}
			if ok && kind == "poc" {
				added = true
				fresh = fresh || !r.old(nowT)
			}
			count++
		}
		// A CVE added since the last archive scan is matched for the first
		// time: its PoCs may be years old, so they are not "published" now.
		// Nor are repos that are themselves old and only now matched.
		if e == nil && added && (known[id] >= lastScan || !fresh) {
			e = s.Store.MarkBaseline(ctx, tx, id, "github")
		}
		if e == nil {
			e = tx.Commit()
		} else {
			tx.Rollback()
		}
		if e != nil {
			return 0, e
		}
	}
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return count, err
	}
	defer tx.Rollback()
	if err = s.gradeLeftovers(ctx, tx); err != nil {
		return count, err
	}
	if err = source.MarkScanned(ctx, tx, s.Name()); err != nil {
		return count, err
	}
	return count, tx.Commit()
}

// gradeLeftovers grades GitHub rows that are still ungraded after a scan
// (repos no longer in the archive) from the repository name in their URL.
func (s *Source) gradeLeftovers(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT cve_id,url,first_seen FROM exploits WHERE source='github' AND kind='poc' AND grade=''`)
	if err != nil {
		return err
	}
	var left []store.Exploit
	for rows.Next() {
		var x store.Exploit
		if err = rows.Scan(&x.CVEID, &x.URL, &x.FirstSeen); err != nil {
			rows.Close()
			return err
		}
		left = append(left, x)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	for _, x := range left {
		name := x.URL[strings.LastIndex(strings.TrimSuffix(x.URL, "/"), "/")+1:]
		x.Kind, x.Grade = Classify(x.CVEID, name, "", nil)
		x.Source = "github"
		if _, err = s.Store.UpsertRepo(ctx, x, tx); err != nil {
			return err
		}
	}
	return nil
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}
