package risk

import (
	"reflect"
	"testing"
)

func TestEvaluateRulesAndBoundaries(t *testing.T) {
	tests := []struct {
		name    string
		in      Input
		high    bool
		reasons []string
	}{
		{name: "no signal"},
		{name: "kev", in: Input{KEV: true}, high: true, reasons: []string{"kev"}},
		{name: "epss exact threshold", in: Input{EPSS: .50}, high: true, reasons: []string{"epss"}},
		{name: "epss below threshold", in: Input{EPSS: .4999}},
		{name: "cvss exact threshold and poc", in: Input{CVSS: 9, HasExploit: true}, high: true, reasons: []string{"cvss+poc"}},
		{name: "cvss requires exploit", in: Input{CVSS: 10}},
		{name: "manual with reason", in: Input{Manual: true, ManualReason: "reviewed"}, high: true, reasons: []string{"manual"}},
		{name: "manual without reason", in: Input{Manual: true}},
		{name: "all rules", in: Input{KEV: true, EPSS: .5, CVSS: 9, HasExploit: true, Manual: true, ManualReason: "reviewed"}, high: true, reasons: []string{"kev", "epss", "cvss+poc", "manual"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.reasons == nil {
				tt.reasons = []string{}
			}
			high, reasons := Evaluate(tt.in, Config{})
			if high != tt.high || !reflect.DeepEqual(reasons, tt.reasons) {
				t.Fatalf("Evaluate() = (%v, %v), want (%v, %v)", high, reasons, tt.high, tt.reasons)
			}
		})
	}
}

func TestEPSSJump(t *testing.T) {
	tests := []struct {
		name    string
		history []EPSSPoint
		want    bool
	}{
		{name: "insufficient history", history: []EPSSPoint{{.01, "2026-01-01"}}},
		{name: "jump at thresholds", history: []EPSSPoint{{.01, "2026-01-01"}, {.21, "2026-01-08"}}, want: true},
		{name: "increase too small", history: []EPSSPoint{{.01, "2026-01-01"}, {.209, "2026-01-08"}}},
		{name: "new score below minimum", history: []EPSSPoint{{0, "2026-01-01"}, {.1, "2026-01-08"}}},
		{name: "outside seven days", history: []EPSSPoint{{.01, "2026-01-01"}, {.3, "2026-01-09"}}},
		{name: "unordered history", history: []EPSSPoint{{.21, "2026-01-08"}, {.01, "2026-01-01"}}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := EPSSJump(tt.history, Config{}); got != tt.want {
				t.Fatalf("EPSSJump() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestVendorPSIRTExploitationIsOneReason(t *testing.T) {
	high, reasons := Evaluate(Input{ITW: []string{"fortinet", "msrc", "pan"}}, Config{})
	if !high || len(reasons) != 2 || reasons[0] != "msrc" || reasons[1] != "vendor" {
		t.Fatalf("high=%v reasons=%v", high, reasons)
	}
}
