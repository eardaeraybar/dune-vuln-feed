package schedule

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"dune/internal/db"
	"dune/internal/store"
)

// virtualClock jumps forward instantly on After, so long waits cost nothing.
type virtualClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *virtualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *virtualClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	c.mu.Unlock()
	ch := make(chan time.Time, 1)
	ch <- now
	return ch
}

type call struct {
	name string
	at   time.Time
}

// memRunner records runs into an in-memory history, like the collector does via source_runs.
type memRunner struct {
	clock   *virtualClock
	mu      sync.Mutex
	hist    map[string]Last
	calls   []call
	fail    map[string]int // remaining failures per source
	limit   int
	cancel  context.CancelFunc
	running int
	maxPar  int
}

func (r *memRunner) RunSources(_ context.Context, _ bool, _ int, names []string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.running++
	if r.running > r.maxPar {
		r.maxPar = r.running
	}
	defer func() { r.running-- }()
	name := names[0]
	now := r.clock.Now()
	r.calls = append(r.calls, call{name, now})
	var err error
	if r.fail[name] > 0 {
		r.fail[name]--
		err = errors.New("boom")
	}
	r.hist[name] = Last{Started: now, OK: err == nil}
	if len(r.calls) >= r.limit {
		r.cancel()
	}
	return err
}

func (r *memRunner) history(context.Context) (map[string]Last, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]Last, len(r.hist))
	for k, v := range r.hist {
		out[k] = v
	}
	return out, nil
}

var t0 = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

func run(t *testing.T, hist map[string]Last, fail map[string]int, limit int) *memRunner {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clock := &virtualClock{now: t0}
	if hist == nil {
		hist = map[string]Last{}
	}
	r := &memRunner{clock: clock, hist: hist, fail: fail, limit: limit, cancel: cancel}
	s := Scheduler{Runner: r, History: r.history, Clock: clock, Sources: testSources}
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("scheduler did not stop")
	}
	return r
}

// testSources pins the cadences these tests reason about, independent of the
// production Frequencies.
var testSources = []Source{
	{Name: "kev", Every: time.Hour},
	{Name: "nvd", Every: time.Hour},
	{Name: "poc", Every: 6 * time.Hour},
	{Name: "epss", Every: 24 * time.Hour},
}

func TestNeverRunSourcesRunAtStartup(t *testing.T) {
	r := run(t, nil, nil, 4)
	want := []string{"kev", "nvd", "poc", "epss"}
	for i, c := range r.calls {
		if c.name != want[i] || !c.at.Equal(t0) {
			t.Fatalf("call %d = %v, want %s at boot (%v)", i, c, want[i], r.calls)
		}
	}
}

func TestOverdueAfterRestartRunsImmediatelyAndNotDueWaits(t *testing.T) {
	hist := map[string]Last{
		"kev":  {Started: t0.Add(-2 * time.Hour), OK: true},    // overdue
		"nvd":  {Started: t0.Add(-10 * time.Minute), OK: true}, // due in 50 min
		"poc":  {Started: t0.Add(-time.Hour), OK: true},        // due in 5 h
		"epss": {Started: t0.Add(-23 * time.Hour), OK: true},   // due in 1 h
	}
	r := run(t, hist, nil, 4)
	if r.calls[0].name != "kev" || !r.calls[0].at.Equal(t0) {
		t.Fatalf("overdue kev not run at startup: %v", r.calls)
	}
	if r.calls[1].name != "nvd" || !r.calls[1].at.Equal(t0.Add(50*time.Minute)) {
		t.Fatalf("nvd: %v", r.calls[1])
	}
	found := false
	for _, c := range r.calls {
		if c.name == "epss" {
			found = true
			if !c.at.Equal(t0.Add(time.Hour)) {
				t.Fatalf("epss after restart must run 1 h later (23 h of 24 h elapsed): %v", c)
			}
			break
		}
	}
	if !found {
		t.Fatalf("epss never ran: %v", r.calls)
	}
}

func TestErrorRetriesWithinFifteenMinutes(t *testing.T) {
	hist := map[string]Last{
		"kev":  {Started: t0, OK: true},
		"nvd":  {Started: t0, OK: true},
		"poc":  {Started: t0, OK: true},
		"epss": {Started: t0.Add(-25 * time.Hour), OK: true},
	}
	r := run(t, hist, map[string]int{"epss": 1}, 2)
	if r.calls[0].name != "epss" || r.calls[1].name != "epss" {
		t.Fatalf("calls=%v", r.calls)
	}
	if gap := r.calls[1].at.Sub(r.calls[0].at); gap != RetryAfterError {
		t.Fatalf("retry gap=%s, want %s", gap, RetryAfterError)
	}
}

func TestNeverRunsTwoSourcesConcurrently(t *testing.T) {
	r := run(t, nil, nil, 12)
	if r.maxPar != 1 {
		t.Fatalf("max parallel runs=%d", r.maxPar)
	}
}

func TestRunnerThatRecordsNothingDoesNotSpin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clock := &virtualClock{now: t0}
	var calls []time.Time
	runner := runnerFunc(func() error {
		calls = append(calls, clock.Now())
		if len(calls) == 3 {
			cancel()
		}
		return errors.New("database is locked")
	})
	s := Scheduler{Runner: runner, Clock: clock, Sources: []Source{{Name: "kev", Every: time.Hour}},
		History: func(context.Context) (map[string]Last, error) { return map[string]Last{}, nil }}
	if err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if calls[1].Sub(calls[0]) != RetryAfterError {
		t.Fatalf("unrecorded failing run retried after %s", calls[1].Sub(calls[0]))
	}
}

type runnerFunc func() error

func (f runnerFunc) RunSources(context.Context, bool, int, []string) error { return f() }

func TestDBHistoryReadsLatestFinishedRun(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "s.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	st := store.Store{DB: d}
	ctx := context.Background()
	id1, _ := st.StartRun(ctx, "kev", t0.Add(-2*time.Hour))
	_ = st.FinishRun(ctx, id1, "success", "", 1, t0.Add(-2*time.Hour))
	id2, _ := st.StartRun(ctx, "kev", t0.Add(-time.Hour))
	_ = st.FinishRun(ctx, id2, "error", "x", 0, t0.Add(-time.Hour))
	_, _ = st.StartRun(ctx, "kev", t0) // still running: ignored
	h, err := DBHistory(d)(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := h["kev"]; !got.Started.Equal(t0.Add(-time.Hour)) || got.OK {
		t.Fatalf("kev=%+v", got)
	}
}

// slowRunner advances the virtual clock by each source's run time.
type slowRunner struct {
	clock  *virtualClock
	took   map[string]time.Duration
	hist   map[string]Last
	calls  []string
	limit  int
	cancel context.CancelFunc
}

func (r *slowRunner) RunSources(_ context.Context, _ bool, _ int, names []string) error {
	name := names[0]
	r.hist[name] = Last{Started: r.clock.Now(), OK: true}
	r.calls = append(r.calls, name)
	r.clock.After(r.took[name])
	if len(r.calls) >= r.limit {
		r.cancel()
	}
	return nil
}

func (r *slowRunner) history(context.Context) (map[string]Last, error) {
	out := map[string]Last{}
	for k, v := range r.hist {
		out[k] = v
	}
	return out, nil
}

// A source whose run outlasts its interval must not starve the sources listed
// after it (seen live: an 80-minute NVD run kept kev and nvd always overdue).
func TestSlowSourceDoesNotStarveOthers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clock := &virtualClock{now: t0}
	hist := map[string]Last{}
	sources := []Source{{"kev", time.Hour}, {"nvd", time.Hour}, {"osv", 2 * time.Hour}, {"csaf", 6 * time.Hour}}
	for _, s := range sources {
		hist[s.Name] = Last{Started: t0.Add(-8 * time.Hour), OK: true}
	}
	hist["kev"] = Last{Started: t0.Add(-90 * time.Minute), OK: true}
	hist["nvd"] = Last{Started: t0.Add(-80 * time.Minute), OK: true}
	r := &slowRunner{clock: clock, took: map[string]time.Duration{"nvd": 80 * time.Minute}, hist: hist, limit: 8, cancel: cancel}
	s := Scheduler{Runner: r, History: r.history, Clock: clock, Sources: sources}
	if err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	ran := map[string]bool{}
	for _, c := range r.calls[:4] {
		ran[c] = true
	}
	if !ran["osv"] || !ran["csaf"] {
		t.Fatalf("overdue osv/csaf starved: %v", r.calls)
	}
	if r.calls[0] != "osv" && r.calls[0] != "csaf" {
		t.Fatalf("longest-waiting source must run first: %v", r.calls)
	}
}

// A run cut short by a restart is due again at startup, even one that would
// otherwise wait out its interval (seen live: csaf "partial ... context
// canceled" waited 6 h).
func TestInterruptedRunReRunsAtStartup(t *testing.T) {
	hist := map[string]Last{
		"kev":  {Started: t0.Add(-time.Minute), OK: true},
		"nvd":  {Started: t0.Add(-time.Minute), OK: true},
		"poc":  {Started: t0.Add(-2 * time.Minute), OK: true, Interrupted: true},
		"epss": {Started: t0.Add(-time.Minute), OK: true},
	}
	r := run(t, hist, nil, 2)
	if r.calls[0].name != "poc" || !r.calls[0].at.Equal(t0) {
		t.Fatalf("interrupted poc not re-run at startup: %v", r.calls)
	}
	// Once this process has run it, the normal interval applies again.
	if r.calls[1].name == "poc" {
		t.Fatalf("poc re-run in a loop: %v", r.calls)
	}
}

func TestDBHistoryMarksInterruptedRuns(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "s.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	st := store.Store{DB: d}
	ctx := context.Background()
	for _, r := range []struct{ name, status, msg string }{
		{"kev", "interrupted", ""},
		{"csaf", "partial", "siemens: context canceled"}, // recorded before the status existed
		{"nvd", "error", "x"},
		{"osv", "success", ""},
	} {
		id, _ := st.StartRun(ctx, r.name, t0)
		_ = st.FinishRun(ctx, id, r.status, r.msg, 0, t0)
	}
	h, err := DBHistory(d)(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"kev": true, "csaf": true, "nvd": false, "osv": false} {
		if h[name].Interrupted != want {
			t.Fatalf("%s interrupted=%v, want %v", name, h[name].Interrupted, want)
		}
	}
}

func TestSetEvery(t *testing.T) {
	old := append([]Source(nil), Frequencies...)
	t.Cleanup(func() { Frequencies = old })
	if err := SetEvery(10*time.Minute, "nvd", "nvdhistory"); err != nil {
		t.Fatal(err)
	}
	for i, f := range Frequencies {
		want := old[i].Every
		if f.Name == "nvd" || f.Name == "nvdhistory" {
			want = 10 * time.Minute
		}
		if f.Every != want {
			t.Errorf("%s: %s, want %s", f.Name, f.Every, want)
		}
	}
	if SetEvery(time.Second, "nvd") == nil {
		t.Error("one second accepted")
	}
}
