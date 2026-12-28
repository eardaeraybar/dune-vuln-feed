// Package search parses Dune's structured search syntax, e.g.
//
//	vendor:microsoft cvss:>=9 kev:true "remote code execution"
//
// Parsing never fails: unknown keys and invalid values become free text.
package search

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// MaxLen is the longest query parsed; the rest is ignored.
	MaxLen = 512
	// MaxTokens limits how many terms a query may contain.
	MaxTokens = 16
)

// Cmp is a numeric comparison: Op is one of = > >= < <=.
type Cmp struct {
	Op    string
	Value float64
}

// Package names an affected package; Ecosystem is empty when not given.
type Package struct {
	Ecosystem, Name string
}

// Query is a parsed search.
type Query struct {
	Terms    []string // free text (words or quoted phrases)
	Vendors  []string // normalised (see NormName)
	Products []string
	CWEs     []string // CWE-NNN
	Years    []int    // CVE id year
	Packages []Package
	CVSS     []Cmp
	EPSS     []Cmp
	Score    []Cmp
	// Flags: kev, itw, exploit (any public exploit), exp, poc, nuclei, patch.
	Flags map[string]bool
}

// Empty reports whether the query has no conditions.
func (q Query) Empty() bool {
	return len(q.Terms)+len(q.Vendors)+len(q.Products)+len(q.CWEs)+len(q.Years)+len(q.Packages)+len(q.CVSS)+len(q.EPSS)+len(q.Score)+len(q.Flags) == 0
}

// Merge appends every condition of o to q.
func (q *Query) Merge(o Query) {
	q.Terms = append(q.Terms, o.Terms...)
	q.Vendors = append(q.Vendors, o.Vendors...)
	q.Products = append(q.Products, o.Products...)
	q.CWEs = append(q.CWEs, o.CWEs...)
	q.Years = append(q.Years, o.Years...)
	q.Packages = append(q.Packages, o.Packages...)
	q.CVSS = append(q.CVSS, o.CVSS...)
	q.EPSS = append(q.EPSS, o.EPSS...)
	q.Score = append(q.Score, o.Score...)
	for k, v := range o.Flags {
		if q.Flags == nil {
			q.Flags = map[string]bool{}
		}
		q.Flags[k] = v
	}
}

// FlagNames lists the boolean keys in display order.
var FlagNames = []string{"kev", "itw", "exploit", "exp", "poc", "nuclei", "patch"}

var flagSet = func() map[string]bool {
	m := map[string]bool{}
	for _, f := range FlagNames {
		m[f] = true
	}
	return m
}()

// Ecosystems maps lower-case OSV ecosystem names to their canonical spelling.
var Ecosystems = map[string]string{}

func init() {
	for _, e := range []string{"npm", "PyPI", "Go", "Maven", "NuGet", "crates.io", "RubyGems", "Packagist", "Hex", "Pub", "Hackage", "CRAN", "SwiftURL", "GitHub Actions", "Debian", "Ubuntu", "Alpine", "Linux", "Android", "OSS-Fuzz", "Rocky Linux", "AlmaLinux", "Red Hat", "SUSE", "openSUSE", "Wolfi", "Chainguard", "Bitnami", "ConanCenter", "MinimOS", "Photon OS"} {
		Ecosystems[strings.ToLower(e)] = e
	}
}

// CanonicalEcosystem returns the canonical spelling of a known ecosystem,
// or the input unchanged.
func CanonicalEcosystem(e string) string {
	if c, ok := Ecosystems[strings.ToLower(e)]; ok {
		return c
	}
	return e
}

// NormName normalises a vendor or product name the way NVD CPEs spell them:
// trimmed, ASCII lower case, spaces as underscores. It matches the SQL
// lower(replace(trim(x),' ','_')) used to build the index.
// Key is the separator-free match key of a vendor or product name, so the
// CPE slug "paloaltonetworks" and the CNA's "Palo Alto Networks" meet.
func Key(s string) string {
	return strings.NewReplacer("_", "", "-", "", " ", "", ".", "").Replace(strings.ToLower(strings.TrimSpace(s)))
}

func NormName(s string) string {
	s = strings.TrimSpace(s)
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'A' && c <= 'Z':
			b[i] = c + 'a' - 'A'
		case c == ' ':
			b[i] = '_'
		}
	}
	return string(b)
}

var (
	nameRe = regexp.MustCompile(`^[\pL\pN._\-+~!@&'()$:]{1,100}$`)
	pkgRe  = regexp.MustCompile(`^[\pL\pN._\-+~@:/]{1,200}$`)
	cweRe  = regexp.MustCompile(`^(?i:cwe-)?(\d{1,5})$`)
)

// ValidName reports whether a vendor or product name may appear in a URL path.
func ValidName(s string) bool {
	return nameRe.MatchString(s) && s != "." && s != ".."
}

// ValidPackage reports whether a package name may appear in a URL path.
func ValidPackage(s string) bool {
	if !pkgRe.MatchString(s) || strings.HasPrefix(s, "/") || strings.HasSuffix(s, "/") {
		return false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

type token struct {
	text   string // raw text, as typed
	key    string // lower-case key when the token is key:value
	value  string
	quoted bool // whole token was a quoted phrase
}

func tokenize(s string) []token {
	if len(s) > MaxLen {
		s = s[:MaxLen]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	var out []token
	i := 0
	for i < len(s) && len(out) < MaxTokens {
		for i < len(s) && isSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		if s[i] == '"' {
			end := strings.IndexByte(s[i+1:], '"')
			var phrase string
			if end < 0 {
				phrase, i = s[i+1:], len(s)
			} else {
				phrase, i = s[i+1:i+1+end], i+end+2
			}
			if p := strings.TrimSpace(phrase); p != "" {
				out = append(out, token{text: p, quoted: true})
			}
			continue
		}
		for i < len(s) && !isSpace(s[i]) && s[i] != '"' {
			i++
		}
		word := s[start:i]
		if k, v, ok := strings.Cut(word, ":"); ok && k != "" {
			if v == "" && i < len(s) && s[i] == '"' { // key:"quoted value"
				end := strings.IndexByte(s[i+1:], '"')
				if end < 0 {
					v, i = s[i+1:], len(s)
				} else {
					v, i = s[i+1:i+1+end], i+end+2
				}
				word = k + ":" + v
			}
			out = append(out, token{text: word, key: strings.ToLower(k), value: strings.TrimSpace(v)})
			continue
		}
		if word != "" {
			out = append(out, token{text: word})
		}
	}
	return out
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// Parse turns a query string into structured conditions.
func Parse(s string) Query {
	var q Query
	for _, t := range tokenize(s) {
		if t.quoted || t.key == "" || !q.apply(t.key, t.value) {
			if text := strings.TrimSpace(t.text); text != "" {
				q.Terms = append(q.Terms, text)
			}
		}
	}
	return q
}

// apply adds key:value; it returns false when the key is unknown or the value invalid.
func (q *Query) apply(key, v string) bool {
	if v == "" {
		return false
	}
	switch key {
	case "vendor", "product":
		n := NormName(v)
		if !ValidName(n) {
			return false
		}
		if key == "vendor" {
			q.Vendors = append(q.Vendors, n)
		} else {
			q.Products = append(q.Products, n)
		}
	case "cwe":
		m := cweRe.FindStringSubmatch(v)
		if m == nil {
			return false
		}
		q.CWEs = append(q.CWEs, "CWE-"+m[1])
	case "year":
		y, err := strconv.Atoi(v)
		if err != nil || len(v) != 4 || y < 1988 || y > 2200 {
			return false
		}
		q.Years = append(q.Years, y)
	case "cvss", "epss", "score":
		limit := map[string]float64{"cvss": 10, "epss": 1, "score": 100}[key]
		// EPSS is shown as a percentage, so "epss:>50%" works like "epss:>0.5".
		p, percent := strings.CutSuffix(v, "%")
		if percent {
			if key != "epss" {
				return false
			}
			v, limit = p, 100
		}
		c, ok := parseCmp(v, limit)
		if percent {
			c.Value /= 100
		}
		if !ok {
			return false
		}
		switch key {
		case "cvss":
			q.CVSS = append(q.CVSS, c)
		case "epss":
			q.EPSS = append(q.EPSS, c)
		default:
			q.Score = append(q.Score, c)
		}
	case "package", "pkg":
		p, ok := parsePackage(v)
		if !ok {
			return false
		}
		q.Packages = append(q.Packages, p)
	default:
		if !flagSet[key] {
			return false
		}
		var b bool
		switch strings.ToLower(v) {
		case "true", "yes", "1":
			b = true
		case "false", "no", "0":
		default:
			return false
		}
		if q.Flags == nil {
			q.Flags = map[string]bool{}
		}
		q.Flags[key] = b
	}
	return true
}

func parseCmp(v string, limit float64) (Cmp, bool) {
	op := "="
	for _, o := range []string{">=", "<=", ">", "<", "="} {
		if rest, ok := strings.CutPrefix(v, o); ok {
			op, v = o, rest
			break
		}
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f != f || f < 0 || f > limit {
		return Cmp{}, false
	}
	return Cmp{Op: op, Value: f}, true
}

func parsePackage(v string) (Package, bool) {
	if eco, name, ok := strings.Cut(v, "/"); ok {
		if c, known := Ecosystems[strings.ToLower(eco)]; known {
			if !ValidPackage(name) {
				return Package{}, false
			}
			return Package{Ecosystem: c, Name: name}, true
		}
	}
	if !ValidPackage(v) {
		return Package{}, false
	}
	return Package{Name: v}, true
}
