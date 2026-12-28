// Package schedule runs collector sources on independent cadences.
//
// A single loop decides which source is due next from persisted run history
// (source_runs), so restarts never postpone a source by a full interval and two
// sources never run at the same time (SQLite has a single writer anyway).
package schedule

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Runner runs the named sources once (the collector).
type Runner interface {
	RunSources(ctx context.Context, backfill bool, days int, names []string) error
}

// Clock abstracts time for tests.
type Clock interface {
	Now() time.Time
	After(time.Duration) <-chan time.Time
}

type realClock struct{}

func (realClock) Now() time.Time                         { return time.Now() }
func (realClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// Last is the most recent finished run of a source.
type Last struct {
	Started time.Time
	OK      bool // success or partial
	// Interrupted: the run was cut short by a shutdown or restart. It is due
	// again at once instead of waiting out its interval.
	Interrupted bool
}

// History returns the latest finished run per source name.
type History func(ctx context.Context) (map[string]Last, error)

// Source is one scheduled source.
type Source struct {
	Name  string
	Every time.Duration
}

// Frequencies are as short as each upstream allows: freshness matters more
// than gentle cadences. Every fetch is a conditional GET, so polling an
// unchanged feed costs one 304. Runs are sequential; on a small server the
// slowest run (csaf) averages ~35 s and peaks ~90 s, so even the 5-minute
// sources never queue up. NVD asks clients to wait two hours between runs.
var Frequencies = []Source{
	{Name: "kev", Every: 5 * time.Minute},
	{Name: "nvd", Every: 2 * time.Hour},
	{Name: "poc", Every: 30 * time.Minute},
	{Name: "epss", Every: 30 * time.Minute}, // daily file; frequent checks catch it soon after publication
	{Name: "cveorg", Every: 5 * time.Minute},
	{Name: "osv", Every: 15 * time.Minute},
	{Name: "malware", Every: 5 * time.Minute},
	{Name: "advisoryfeeds", Every: 10 * time.Minute},
	{Name: "psirt", Every: 10 * time.Minute},
	{Name: "euvd", Every: 15 * time.Minute},
	{Name: "circl", Every: 15 * time.Minute},
	{Name: "csaf", Every: 30 * time.Minute},
	{Name: "nvdhistory", Every: 2 * time.Hour},
	{Name: "p0itw", Every: 30 * time.Minute},
	{Name: "exploitdb", Every: 30 * time.Minute},
	{Name: "metasploit", Every: 30 * time.Minute},
	{Name: "nuclei", Every: 30 * time.Minute},
	{Name: "epsshistory", Every: 24 * time.Hour},
}

// SetEvery changes how often the named sources run. Call it at start-up.
func SetEvery(every time.Duration, names ...string) error {
	if every < 5*time.Minute || every > 24*time.Hour {
		return fmt.Errorf("interval %s is not between 5m and 24h", every)
	}
	for i := range Frequencies {
		for _, n := range names {
			if Frequencies[i].Name == n {
				Frequencies[i].Every = every
			}
		}
	}
	return nil
}

const (
	// RetryAfterError caps the wait after a failed run.
	RetryAfterError = 10 * time.Minute
)

type Scheduler struct {
	Runner  Runner
	History History
	Clock   Clock
	Sources []Source
	OnError func(source string, err error)
}

// Next returns when src is due, given its last finished run. Overdue and
// never-run sources are due now; runs are sequential, so they never overlap.
func Next(src Source, last Last, found bool, now time.Time) time.Time {
	due := dueAt(src, last, found)
	if due.Before(now) {
		return now
	}
	return due
}

// dueAt is when src became (or becomes) due, not clamped to now; a never-run
// source has been due forever. The scheduler runs the source with the earliest
// dueAt, so the longest-waiting overdue source goes first. Clamping before
// comparing would let the first sources in the list win every tie and starve
// the rest whenever one run outlasts another source's interval.
func dueAt(src Source, last Last, found bool) time.Time {
	if !found {
		return time.Time{}
	}
	if last.Interrupted {
		return last.Started
	}
	wait := src.Every
	if !last.OK && RetryAfterError < wait {
		wait = RetryAfterError
	}
	return last.Started.Add(wait)
}

// Run blocks until ctx is cancelled. A run in progress gets ctx and is waited for.
func (s Scheduler) Run(ctx context.Context) error {
	if s.Runner == nil || s.History == nil {
		return errors.New("scheduler needs a runner and a history")
	}
	clock := s.Clock
	if clock == nil {
		clock = realClock{}
	}
	sources := s.Sources
	if sources == nil {
		sources = Frequencies
	}
	for _, src := range sources {
		if src.Every <= 0 {
			return fmt.Errorf("source %q has invalid interval", src.Name)
		}
	}
	// attempted remembers this process's own runs, so a run that could not be
	// recorded (e.g. database error) is not retried in a tight loop.
	attempted := map[string]Last{}
	for {
		hist, err := s.History(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			s.report("schedule", err)
			hist = nil
		}
		now := clock.Now()
		next, nextAt := -1, time.Time{}
		for i, src := range sources {
			last, found := hist[src.Name]
			if a, ok := attempted[src.Name]; ok {
				if !found || a.Started.After(last.Started) {
					last, found = a, true
				}
				// Only runs cut short before this process started are
				// re-run at once; this process's own runs follow the
				// normal rules, so a run that keeps ending in "canceled"
				// cannot spin.
				last.Interrupted = false
			}
			due := dueAt(src, last, found)
			if next < 0 || due.Before(nextAt) {
				next, nextAt = i, due
			}
		}
		if wait := nextAt.Sub(now); wait > 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-clock.After(wait):
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		name := sources[next].Name
		started := clock.Now()
		err = s.Runner.RunSources(ctx, false, 0, []string{name})
		if err != nil {
			s.report(name, err)
		}
		attempted[name] = Last{Started: started, OK: err == nil}
	}
}

func (s Scheduler) report(name string, err error) {
	if s.OnError != nil {
		s.OnError(name, err)
	}
}

// DBHistory reads the latest finished run per source from source_runs.
func DBHistory(db *sql.DB) History {
	return func(ctx context.Context) (map[string]Last, error) {
		rows, err := db.QueryContext(ctx, `
			SELECT r.source, r.started_at, r.status, COALESCE(r.error, '')
			FROM source_runs r
			JOIN (SELECT source, max(id) AS id FROM source_runs WHERE status <> 'running' GROUP BY source) m
			  ON m.id = r.id`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := map[string]Last{}
		for rows.Next() {
			var name, started, status, message string
			if err := rows.Scan(&name, &started, &status, &message); err != nil {
				return nil, err
			}
			t, err := time.Parse(time.RFC3339Nano, started)
			if err != nil {
				return nil, fmt.Errorf("source_runs %s started_at %q: %w", name, started, err)
			}
			out[name] = Last{
				Started: t,
				OK:      status == "success" || status == "partial",
				// Runs recorded before the "interrupted" status existed
				// show the shutdown as a "context canceled" error.
				Interrupted: status == "interrupted" || strings.Contains(message, "context canceled"),
			}
		}
		return out, rows.Err()
	}
}
