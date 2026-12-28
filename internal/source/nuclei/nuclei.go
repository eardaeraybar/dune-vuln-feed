// Package nuclei imports projectdiscovery/nuclei-templates cves.json: a CVE
// with a template can be mass-scanned, shown as the Nuclei badge.
package nuclei

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"time"

	"dune/internal/source"
	"dune/internal/store"
)

const DefaultURL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"

type Source struct {
	Store  store.Store
	Client *source.HTTPClient
	URL    string
	Now    func() time.Time
}

func (s *Source) Name() string { return "nuclei" }

func (s *Source) Fetch(ctx context.Context, _ time.Time) error {
	return source.Run(ctx, s.Store, s.Name(), s.fetch)
}

type line struct {
	ID   string `json:"ID"`
	Path string `json:"file_path"`
	Info struct {
		Name     string `json:"Name"`
		Severity string `json:"Severity"`
	} `json:"Info"`
}

func (s *Source) fetch(ctx context.Context) (int, error) {
	u := s.URL
	if u == "" {
		u = DefaultURL
	}
	c := s.Client
	if c == nil {
		c = &source.HTTPClient{MaxBody: 64 << 20}
	}
	known, err := source.KnownCVEs(ctx, s.Store.DB)
	if err != nil {
		return 0, err
	}
	resp, err := source.Get(ctx, s.Store, c, u, false, nil)
	if err != nil {
		return 0, err
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return 0, err
	}
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := source.TS(source.Now(s.Now))
	count := 0
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		var l line
		if json.Unmarshal(sc.Bytes(), &l) != nil {
			continue
		}
		id := strings.ToUpper(l.ID)
		if !known[id] {
			continue
		}
		changed, err := s.Store.UpsertSignal(ctx, store.Signal{CVEID: id, Source: "nuclei", Kind: "nuclei", Value: l.Info.Name, URL: "https://github.com/projectdiscovery/nuclei-templates/blob/main/" + l.Path}, now, tx)
		if err != nil {
			return 0, err
		}
		if changed {
			count++
		}
	}
	if err = sc.Err(); err != nil {
		return 0, err
	}
	return count, tx.Commit()
}
