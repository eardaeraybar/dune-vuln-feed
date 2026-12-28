// Package score computes Dune's composite 0–100 priority score.
// The score is a pure function of a CVE's facts; every point is explained by
// a Component so the breakdown can be shown to users.
package score

import (
	"fmt"
	"math"
	"strings"
)

// Input holds the facts the score is computed from.
type Input struct {
	KEV     bool // listed in CISA KEV
	ITW     bool // any other exploited-in-the-wild signal (P0, EUVD, MSRC, SSVC active)
	Exploit bool // weaponised exploit (Exploit-DB, Metasploit)
	PoC     bool // public proof of concept (PoC-in-GitHub, SSVC exploitation=poc)
	Nuclei  bool // Nuclei template exists (mass-scannable)

	HasEPSS        bool
	EPSS           float64 // 0–1
	EPSSPercentile float64 // 0–1, zero when unknown

	HasCVSS bool
	CVSS    float64 // 0–10

	Automatable bool      // SSVC automatable=yes
	Fix         FixStatus // what is known about a fix
}

// FixStatus says what the sources tell about a fix. Missing evidence is
// FixUnknown, not FixNone: only a vendor saying there is no fix scores.
type FixStatus string

const (
	FixUnknown   FixStatus = ""          // no source says anything
	FixAvailable FixStatus = "available" // Patch reference, advisory fixed / vendor_fix, fixed version
	FixLikely    FixStatus = "likely"    // only a vendor advisory reference
	FixNone      FixStatus = "none"      // a vendor says no fix exists or is planned
)

// Component is one explained part of the score.
type Component struct {
	Name   string `json:"name"`
	Points int    `json:"points"`
	Max    int    `json:"max"`
	Why    string `json:"why"`
}

// Component maxima; they add up to 100.
const (
	MaxExploitation = 40
	MaxLikelihood   = 25
	MaxSeverity     = 25
	MaxAutomatable  = 5
	MaxNoFix        = 5
)

// Score returns the total (0–100) and its components in display order.
func Score(in Input) (int, []Component) {
	comps := []Component{exploitation(in), likelihood(in), severity(in), automatable(in), noFix(in)}
	total := 0
	for _, c := range comps {
		total += c.Points
	}
	return min(max(total, 0), 100), comps
}

func exploitation(in Input) Component {
	c := Component{Name: "Exploitation", Max: MaxExploitation}
	var why []string
	switch {
	case in.KEV:
		c.Points = 40
		why = append(why, "listed in CISA KEV")
	case in.ITW:
		c.Points = 40
		why = append(why, "reported exploited in the wild")
	case in.Exploit:
		c.Points = 30
		why = append(why, "weaponised public exploit")
	case in.PoC:
		c.Points = 20
		why = append(why, "public proof of concept")
	}
	if in.Nuclei {
		c.Points += 5
		why = append(why, "Nuclei template (mass-scannable)")
	}
	c.Points = min(c.Points, c.Max)
	if len(why) == 0 {
		c.Why = "No known exploitation or public exploit"
	} else {
		c.Why = capitalize(strings.Join(why, "; "))
	}
	return c
}

// Percent formats an EPSS probability (0-1) for display: "2.1%", or two
// decimals below 0.1% so that small scores do not read as zero.
func Percent(v float64) string {
	if v > 0 && v < 0.001 {
		return fmt.Sprintf("%.2f%%", v*100)
	}
	return fmt.Sprintf("%.1f%%", v*100)
}

func likelihood(in Input) Component {
	c := Component{Name: "Likelihood (EPSS)", Max: MaxLikelihood}
	if !in.HasEPSS {
		c.Why = "No EPSS score"
		return c
	}
	byScore := 0
	switch e := in.EPSS; {
	case e >= 0.50:
		byScore = 25
	case e >= 0.20:
		byScore = 20
	case e >= 0.10:
		byScore = 15
	case e >= 0.05:
		byScore = 10
	case e >= 0.01:
		byScore = 5
	}
	byPct := 0
	switch p := in.EPSSPercentile; {
	case p >= 0.99:
		byPct = 15
	case p >= 0.95:
		byPct = 10
	case p >= 0.90:
		byPct = 5
	}
	c.Points = max(byScore, byPct)
	c.Why = "EPSS " + Percent(in.EPSS)
	return c
}

func severity(in Input) Component {
	c := Component{Name: "Severity (CVSS)", Max: MaxSeverity}
	if !in.HasCVSS {
		c.Why = "No CVSS score"
		return c
	}
	c.Points = min(max(int(math.Round(in.CVSS*2.5)), 0), c.Max)
	c.Why = fmt.Sprintf("CVSS %.1f", in.CVSS)
	return c
}

func automatable(in Input) Component {
	c := Component{Name: "Automatable", Max: MaxAutomatable, Why: "Not marked automatable"}
	if in.Automatable {
		c.Points, c.Why = MaxAutomatable, "CISA SSVC: exploitation can be automated"
	}
	return c
}

func noFix(in Input) Component {
	c := Component{Name: "No fix yet", Max: MaxNoFix}
	switch in.Fix {
	case FixNone:
		c.Points, c.Why = MaxNoFix, "Vendor says no fix is available"
	case FixAvailable:
		c.Why = "A patch or fixed version is known"
	case FixLikely:
		c.Why = "Vendor advisory published; fix likely"
	default:
		c.Why = "Fix status unknown"
	}
	return c
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
