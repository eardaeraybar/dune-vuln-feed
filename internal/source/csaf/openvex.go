package csaf

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"runtime"
	"strings"
	"sync"

	"github.com/ulikunitz/xz"

	"dune/internal/source"
	"dune/internal/store"
)

// maxVEXDoc caps one document in an archive (the largest seen is 17 MB).
const maxVEXDoc = 64 << 20

// openVEX is the subset of an OpenVEX document Dune reads.
type openVEX struct {
	Statements []struct {
		Timestamp   string          `json:"timestamp"`
		Status      string          `json:"status"`
		StatusNotes string          `json:"status_notes"`
		Products    json.RawMessage `json:"products"`
	} `json:"statements"`
}

var (
	priorityRe = regexp.MustCompile(`classified this CVE as of (\w+) priority`)
	sourcePkg  = []byte("arch=source")
)

// vexKeys maps OpenVEX statuses to CSAF product_status keys.
var vexKeys = map[string]string{"affected": "known_affected", "not_affected": "known_not_affected", "fixed": "fixed", "under_investigation": "under_investigation"}

// parseOpenVEX turns one document into the advisory of cve. Products are
// counted per source package and release: Ubuntu also lists every binary
// package on every architecture, and those numbers say nothing. ok is false
// when no statement names a source package.
//
// Ubuntu has no "will not fix" status, so the advisory never says "no fix".
func parseOpenVEX(b []byte, cve string) (a store.Advisory, ok bool, err error) {
	var d openVEX
	if err = json.Unmarshal(b, &d); err != nil {
		return a, false, err
	}
	counts := map[string]int{}
	a = store.Advisory{ID: cve, CVEID: cve}
	for _, s := range d.Statements {
		if k := vexKeys[s.Status]; k != "" {
			counts[k] += bytes.Count(s.Products, sourcePkg)
		}
		if s.Timestamp != "" && (a.Published == "" || s.Timestamp < a.Published) {
			a.Published = s.Timestamp
		}
		if m := priorityRe.FindStringSubmatch(s.StatusNotes); m != nil && a.Title == "" {
			a.Title = m[1] + " priority"
		}
	}
	a.Status = statusCounts(counts)
	return a, a.Status != "", nil
}

// archive reads a provider that publishes all its OpenVEX documents as one
// tar.xz. The archive is fetched with a conditional GET and read in full
// whenever it changes, so CVEs tracked since the last read are matched too.
func (s *Source) archive(ctx context.Context, c *source.HTTPClient, p Provider, known map[string]bool) (int, error) {
	resp, err := source.Get(ctx, s.Store, c, p.Archive, true, nil)
	if err == source.ErrNotModified {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	// Reading takes longer than the HTTP client's timeout: download first.
	f, err := os.CreateTemp("", "dune-vex-*.tar.xz")
	if err != nil {
		return 0, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = io.Copy(f, resp.Body); err != nil {
		return 0, err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	rows, err := readArchive(ctx, f, known)
	if err != nil {
		return 0, err
	}
	now := source.TS(source.Now(s.Now))
	count := 0
	for len(rows) > 0 {
		n := min(500, len(rows))
		changed, err := s.storeArchive(ctx, p, rows[:n], now)
		count += changed
		if err != nil {
			return count, err
		}
		rows = rows[n:]
	}
	return count, s.saveValidators(ctx, p.Archive, resp.Header)
}

func (s *Source) storeArchive(ctx context.Context, p Provider, rows []store.Advisory, now string) (int, error) {
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	count := 0
	for _, a := range rows {
		a.Source, a.URL = p.Name, fmt.Sprintf(p.Page, a.CVEID)
		changed, err := s.Store.UpsertAdvisory(ctx, a, now, tx)
		if err != nil {
			return 0, err
		}
		if changed {
			count++
		}
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return count, nil
}

// readArchive parses the documents of known CVEs. Only the per-CVE documents
// (…/cve/<year>/CVE-….json) are read; the per-notice ones repeat them.
func readArchive(ctx context.Context, r io.Reader, known map[string]bool) ([]store.Advisory, error) {
	xr, err := xz.NewReader(r)
	if err != nil {
		return nil, err
	}
	type job struct {
		cve  string
		body []byte
	}
	var (
		jobs = make(chan job)
		wg   sync.WaitGroup
		mu   sync.Mutex
		out  []store.Advisory
		bad  error
	)
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			for j := range jobs {
				a, ok, err := parseOpenVEX(j.body, j.cve)
				mu.Lock()
				if err != nil && bad == nil {
					bad = fmt.Errorf("%s: %w", j.cve, err)
				}
				if err == nil && ok {
					out = append(out, a)
				}
				mu.Unlock()
			}
		})
	}
	read := func() error {
		tr := tar.NewReader(xr)
		docs := 0
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			h, err := tr.Next()
			if errors.Is(err, io.EOF) {
				if docs == 0 {
					return errors.New("archive has no per-CVE documents")
				}
				return nil
			}
			if err != nil {
				return err
			}
			dir, name := path.Split(h.Name)
			cve := strings.TrimSuffix(name, ".json")
			if h.Typeflag != tar.TypeReg || cve == name || !strings.Contains("/"+dir, "/cve/") || !store.ValidCVEID(cve) {
				continue
			}
			docs++
			if !known[cve] {
				continue
			}
			if h.Size > maxVEXDoc {
				return fmt.Errorf("%s: %d bytes is too large", cve, h.Size)
			}
			body := make([]byte, h.Size)
			if _, err = io.ReadFull(tr, body); err != nil {
				return err
			}
			jobs <- job{cve, body}
		}
	}
	err = read()
	close(jobs)
	wg.Wait()
	if err == nil {
		err = bad
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}
