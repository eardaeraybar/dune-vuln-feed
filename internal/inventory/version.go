package inventory

import (
	"strconv"
	"strings"
	"unicode"
)

// Comparable reports whether v looks like a dotted version Compare can order:
// it starts with a digit (after an optional "v").
func Comparable(v string) bool {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	return v != "" && v[0] >= '0' && v[0] <= '9' && len(v) <= 100
}

// segments splits a version into number and word runs: "1.2.0-rc1" →
// 1 2 0 rc 1. Build metadata ("+…") is dropped.
func segments(v string) []string {
	v = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(v), "v"))
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	var out []string
	cur := []rune{}
	digit := false
	flush := func() {
		if len(cur) > 0 {
			out = append(out, string(cur))
			cur = cur[:0]
		}
	}
	for _, r := range v {
		switch {
		case unicode.IsDigit(r):
			if !digit {
				flush()
			}
			digit = true
			cur = append(cur, r)
		case unicode.IsLetter(r):
			if digit {
				flush()
			}
			digit = false
			cur = append(cur, r)
		default:
			flush()
		}
	}
	flush()
	return out
}

func isNum(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }

// Compare orders two versions the way semver, PEP 440 and most ecosystems
// agree on for common versions: numbers compare numerically, a release sorts
// after its pre-releases ("1.0.0-rc1" < "1.0.0"), and missing trailing
// numbers count as zero ("1.2" = "1.2.0").
func Compare(a, b string) int {
	x, y := segments(a), segments(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		switch {
		case i >= len(x):
			return -tail(y[i:])
		case i >= len(y):
			return tail(x[i:])
		}
		p, q := x[i], y[i]
		switch {
		case isNum(p) && isNum(q):
			if c := cmpNum(p, q); c != 0 {
				return c
			}
		case isNum(p):
			return 1 // 1.0.1 > 1.0.rc
		case isNum(q):
			return -1
		default:
			if c := strings.Compare(p, q); c != 0 {
				return c
			}
		}
	}
	return 0
}

// tail is how a version with extra segments compares to one without them:
// extra zeros are equal, an extra number is newer, a word is a pre-release.
func tail(rest []string) int {
	for _, s := range rest {
		if !isNum(s) {
			return -1
		}
		if strings.Trim(s, "0") != "" {
			return 1
		}
	}
	return 0
}

func cmpNum(p, q string) int {
	p, q = strings.TrimLeft(p, "0"), strings.TrimLeft(q, "0")
	if len(p) != len(q) {
		if len(p) < len(q) {
			return -1
		}
		return 1
	}
	if a, err := strconv.ParseUint(p, 10, 64); err == nil {
		if b, err := strconv.ParseUint(q, 10, 64); err == nil {
			switch {
			case a < b:
				return -1
			case a > b:
				return 1
			}
			return 0
		}
	}
	return strings.Compare(p, q)
}
