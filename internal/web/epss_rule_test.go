package web

import (
	"net/url"
	"strings"
	"testing"
)

// The alert form takes the minimum EPSS as a percentage; it is stored as a
// probability. A value that cannot be read is an error, not "any".
func TestAlertEPSSMinimumIsAPercentage(t *testing.T) {
	s, mb := authServer(t)
	a := signIn(t, s, mb, "a@example.com")
	for _, tc := range []struct {
		in     string
		code   int
		stored float64
		shown  string
	}{
		{"10", 200, 0.1, "10"},
		{"7", 200, 0.07, "7"},
		{"2,5%", 200, 0.025, "2.5"},
		{"100", 200, 1, "100"},
		{"", 200, 0, ""},
		{"101", 400, 0, ""},
		{"-1", 400, 0, ""},
		{"NaN", 400, 0, ""},
		{"ten", 400, 0, ""},
	} {
		s.Store.DB.Exec(`DELETE FROM subscriptions`)
		w := a.do("POST", "/subscriptions", url.Values{"name": {"e"}, "channel": {"webhook"}, "frequency": {"instant"},
			"target": {"https://example.com/hook"}, "min_epss_pct": {tc.in}, "csrf": {a.csrf("/subscriptions/new")}})
		if w.Code != tc.code {
			t.Errorf("%q: status %d, want %d", tc.in, w.Code, tc.code)
			continue
		}
		if tc.code != 200 {
			continue
		}
		var id string
		var got float64
		if err := s.Store.DB.QueryRow(`SELECT id,COALESCE(json_extract(filters,'$.min_epss'),0) FROM subscriptions`).Scan(&id, &got); err != nil {
			t.Fatal(err)
		}
		if got != tc.stored && (got-tc.stored > 1e-12 || tc.stored-got > 1e-12) {
			t.Errorf("%q stored as %v, want %v", tc.in, got, tc.stored)
		}
		if body := a.do("GET", "/subscriptions/"+id, nil).Body.String(); !strings.Contains(body, `name="min_epss_pct" value="`+tc.shown+`"`) {
			t.Errorf("%q: form does not show %q", tc.in, tc.shown)
		}
		if tc.shown != "" {
			if body := a.do("GET", "/account", nil).Body.String(); !strings.Contains(body, "EPSS ≥ "+tc.shown+"%") {
				t.Errorf("%q: alert list lacks the percentage", tc.in)
			}
		}
	}
}
