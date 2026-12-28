package web

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dune/internal/db"
	"dune/internal/store"
)

// A CVE published at 22:30 UTC belongs to the next day in Türkiye: in the
// archive counts, on the archive day and in the date filters.
func TestDaysAreInTurkiyeTime(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "tz.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	st := store.Store{DB: d}
	if _, err = st.UpsertCVE(t.Context(), store.CVE{ID: "CVE-2026-7001", Title: "Late one", Published: "2026-12-18T22:30:00.000"}); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Exec(`INSERT INTO events(cve_id,type,payload,created_at) VALUES('CVE-2026-7001','kev_added','{}','2026-12-18T22:45:00Z')`); err != nil {
		t.Fatal(err)
	}
	s := Server{Store: st, Now: func() time.Time { return time.Date(2026, 12, 19, 22, 0, 0, 0, time.UTC) }}
	if got := s.now().Format(time.DateOnly); got != "2026-12-20" {
		t.Errorf("today = %s", got)
	}
	days, err := st.ArchiveDays(t.Context(), "2026-12-18", "2026-12-19")
	if err != nil || len(days) != 1 || days[0] != (store.DayCount{Day: "2026-12-19", Published: 1, Events: 1}) {
		t.Errorf("archive days %+v, %v", days, err)
	}
	for _, c := range []struct {
		f    store.ListFilter
		want int
	}{
		{store.ListFilter{All: true, PublishedOn: "2026-12-18"}, 0},
		{store.ListFilter{All: true, PublishedOn: "2026-12-19"}, 1},
		{store.ListFilter{All: true, Since: "2026-12-19", Until: "2026-12-19"}, 1},
		{store.ListFilter{All: true, Until: "2026-12-18"}, 0},
		{store.ListFilter{All: true, Since: "2026-12-20"}, 0},
	} {
		if _, n, err := st.ListHighRisk(t.Context(), c.f, 1, 10); err != nil || n != c.want {
			t.Errorf("%+v: %d, %v; want %d", c.f, n, err, c.want)
		}
	}
	r := httptest.NewRequest("GET", "/archive/2026-12-19", nil)
	r.SetPathValue("day", "2026-12-19")
	w := httptest.NewRecorder()
	s.archiveDay(w, r)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "<time>01:45</time>") || !strings.Contains(body, `title="2026-12-19 01:30 TRT"`) {
		t.Errorf("archive day %d misses the local times", w.Code)
	}
}
