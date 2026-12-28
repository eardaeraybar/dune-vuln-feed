package score

import "testing"

func TestScore(t *testing.T) {
	for _, tc := range []struct {
		name  string
		in    Input
		total int
		parts []int // exploitation, likelihood, severity, automatable, no fix
	}{
		{"empty fixed", Input{Fix: FixAvailable}, 0, []int{0, 0, 0, 0, 0}},
		{"empty unknown fix", Input{}, 0, []int{0, 0, 0, 0, 0}},
		{"fix likely", Input{Fix: FixLikely}, 0, []int{0, 0, 0, 0, 0}},
		{"vendor says no fix", Input{Fix: FixNone}, 5, []int{0, 0, 0, 0, 5}},
		{"kev max", Input{KEV: true, Nuclei: true, HasEPSS: true, EPSS: 0.97, EPSSPercentile: 0.999, HasCVSS: true, CVSS: 10, Automatable: true, Fix: FixNone}, 100, []int{40, 25, 25, 5, 5}},
		{"itw equals kev", Input{ITW: true, Fix: FixAvailable}, 40, []int{40, 0, 0, 0, 0}},
		{"exploit plus nuclei", Input{Exploit: true, Nuclei: true, Fix: FixAvailable}, 35, []int{35, 0, 0, 0, 0}},
		{"poc", Input{PoC: true, Fix: FixAvailable}, 20, []int{20, 0, 0, 0, 0}},
		{"nuclei only", Input{Nuclei: true, Fix: FixAvailable}, 5, []int{5, 0, 0, 0, 0}},
		{"epss tiers 0.10", Input{HasEPSS: true, EPSS: 0.10, Fix: FixAvailable}, 15, []int{0, 15, 0, 0, 0}},
		{"epss tiers 0.2", Input{HasEPSS: true, EPSS: 0.25, Fix: FixAvailable}, 20, []int{0, 20, 0, 0, 0}},
		{"epss low but high percentile", Input{HasEPSS: true, EPSS: 0.004, EPSSPercentile: 0.96, Fix: FixAvailable}, 10, []int{0, 10, 0, 0, 0}},
		{"epss tiny", Input{HasEPSS: true, EPSS: 0.0004, EPSSPercentile: 0.1, Fix: FixAvailable}, 0, []int{0, 0, 0, 0, 0}},
		{"cvss 9.8", Input{HasCVSS: true, CVSS: 9.8, Fix: FixAvailable}, 25, []int{0, 0, 25, 0, 0}},
		{"cvss 7.5", Input{HasCVSS: true, CVSS: 7.5, Fix: FixAvailable}, 19, []int{0, 0, 19, 0, 0}},
		{"cvss 5.0", Input{HasCVSS: true, CVSS: 5.0, Fix: FixAvailable}, 13, []int{0, 0, 13, 0, 0}},
		{"cvss out of range", Input{HasCVSS: true, CVSS: 42, Fix: FixAvailable}, 25, []int{0, 0, 25, 0, 0}},
		{"automatable", Input{Automatable: true, Fix: FixAvailable}, 5, []int{0, 0, 0, 5, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			total, comps := Score(tc.in)
			if total != tc.total {
				t.Errorf("total=%d want %d (%+v)", total, tc.total, comps)
			}
			if len(comps) != len(tc.parts) {
				t.Fatalf("components=%d", len(comps))
			}
			sumMax := 0
			for i, c := range comps {
				if c.Points != tc.parts[i] {
					t.Errorf("%s=%d want %d", c.Name, c.Points, tc.parts[i])
				}
				if c.Points < 0 || c.Points > c.Max || c.Why == "" || c.Name == "" {
					t.Errorf("bad component %+v", c)
				}
				sumMax += c.Max
			}
			if sumMax != 100 {
				t.Errorf("maxima add up to %d", sumMax)
			}
		})
	}
}

func TestScoreWhyMentionsFacts(t *testing.T) {
	_, comps := Score(Input{KEV: true, HasEPSS: true, EPSS: 0.53, EPSSPercentile: 0.98, HasCVSS: true, CVSS: 9.8})
	for i, want := range []string{"Listed in CISA KEV", "EPSS 53.0%", "CVSS 9.8"} {
		if comps[i].Why != want {
			t.Errorf("why[%d]=%q want %q", i, comps[i].Why, want)
		}
	}
}
