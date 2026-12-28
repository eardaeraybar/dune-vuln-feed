// Package risk evaluates whether a CVE meets Dune's high-risk rules.
package risk

import "time"

// Input contains the current facts used by the high-risk rules.
type Input struct {
	KEV          bool
	EPSS         float64
	CVSS         float64
	HasExploit   bool
	Manual       bool
	ManualReason string
	// ITW lists sources that report exploitation in the wild besides KEV
	// (p0itw, euvd, enisa, circl, msrc, ssvc, vendor PSIRTs). Each becomes its own reason
	//; vendor PSIRT sources share the "vendor" reason.
	ITW []string
}

// ITWReasons maps signal sources to risk reasons, in display order.
var ITWReasons = []struct{ Source, Reason string }{
	{"p0itw", "p0itw"}, {"euvd", "euvd"}, {"enisa", "enisa"}, {"circl", "circl"}, {"msrc", "msrc"}, {"vulnrichment", "ssvc"},
	{"pan", "vendor"}, {"fortinet", "vendor"}, {"cisco", "vendor"},
}

// Config sets the thresholds used by Evaluate and EPSSJump. Zero values select
// the defaults.
type Config struct {
	EPSSThreshold     float64
	CVSSThreshold     float64
	EPSSJumpThreshold float64
	EPSSJumpMinimum   float64
	EPSSJumpWindow    time.Duration
}

func (c Config) normalized() Config {
	if c.EPSSThreshold == 0 {
		c.EPSSThreshold = 0.50
	}
	if c.CVSSThreshold == 0 {
		c.CVSSThreshold = 9.0
	}
	if c.EPSSJumpThreshold == 0 {
		c.EPSSJumpThreshold = 0.20
	}
	if c.EPSSJumpMinimum == 0 {
		c.EPSSJumpMinimum = 0.10
	}
	if c.EPSSJumpWindow == 0 {
		c.EPSSJumpWindow = 7 * 24 * time.Hour
	}
	return c
}

// Evaluate returns whether any high-risk rule matched and the matching reasons.
// Reasons keep a fixed order and are returned without duplicates.
func Evaluate(in Input, cfg Config) (bool, []string) {
	cfg = cfg.normalized()
	reasons := make([]string, 0, 4)
	if in.KEV {
		reasons = append(reasons, "kev")
	}
	for _, m := range ITWReasons {
		for _, src := range in.ITW {
			if src == m.Source && (len(reasons) == 0 || reasons[len(reasons)-1] != m.Reason) {
				reasons = append(reasons, m.Reason)
				break
			}
		}
	}
	if in.EPSS >= cfg.EPSSThreshold {
		reasons = append(reasons, "epss")
	}
	if in.CVSS >= cfg.CVSSThreshold && in.HasExploit {
		reasons = append(reasons, "cvss+poc")
	}
	if in.Manual && in.ManualReason != "" {
		reasons = append(reasons, "manual")
	}
	return len(reasons) > 0, reasons
}

// EPSSPoint is a score observed on a calendar date (YYYY-MM-DD).
type EPSSPoint struct {
	Score float64
	Date  string
}

// EPSSJump reports whether the newest observation is at least the configured
// amount above an observation within the configured lookback window, and meets
// the minimum new score.
func EPSSJump(history []EPSSPoint, cfg Config) bool {
	if len(history) < 2 {
		return false
	}
	cfg = cfg.normalized()
	latest := -1
	for i := range history {
		if latest < 0 || history[i].Date > history[latest].Date {
			latest = i
		}
	}
	newDate, err := time.Parse("2006-01-02", history[latest].Date)
	if err != nil || history[latest].Score < cfg.EPSSJumpMinimum {
		return false
	}
	for i, point := range history {
		if i == latest || point.Score > history[latest].Score {
			continue
		}
		oldDate, err := time.Parse("2006-01-02", point.Date)
		if err != nil || oldDate.After(newDate) || newDate.Sub(oldDate) > cfg.EPSSJumpWindow {
			continue
		}
		if history[latest].Score-point.Score+1e-12 >= cfg.EPSSJumpThreshold {
			return true
		}
	}
	return false
}
