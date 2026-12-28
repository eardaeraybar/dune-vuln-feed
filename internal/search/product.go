package search

import (
	"strings"
	"unicode"
)

// Tokens splits a name into lower-case words at every character that is not
// a letter or digit: "Exchange_Server 2019" → exchange, server, 2019.
func Tokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}

// NameKey is a name with every separator removed ("PAN-OS" → "panos").
func NameKey(s string) string { return strings.Join(Tokens(s), "") }

// ProductKeys returns what a product filter may equal to match a CVE with
// these vendors and products: each product's leading words joined (so
// "exchange" and "exchangeserver" match "exchange_server_2019"), the same
// after a leading vendor name ("Microsoft Exchange Server" → "exchange…"),
// and vendor plus product ("microsoftexchange…"). A filter therefore matches
// whole leading words only: "server" does not match "exchange_server", and
// "win" does not match "windows".
func ProductKeys(vendors, products []string) map[string]bool {
	out := map[string]bool{}
	var vts [][]string
	seen := map[string]bool{}
	for _, v := range vendors {
		t := Tokens(v)
		if k := strings.Join(t, ""); k != "" && !seen[k] {
			seen[k] = true
			vts = append(vts, t)
		}
	}
	addRuns := func(t []string, from int) {
		k := strings.Join(t[:from], "")
		for i := from; i < len(t); i++ {
			k += t[i]
			out[k] = true
		}
	}
	for _, p := range products {
		pt := Tokens(p)
		if len(pt) == 0 {
			continue
		}
		// A product named after its vendor ("Microsoft Exchange…") never
		// matches the bare vendor name: that is what vendor filters are for.
		from := 0
		for _, vt := range vts {
			if hasPrefix(pt, vt) && len(pt) > len(vt) {
				from = max(from, len(vt))
				addRuns(pt[len(vt):], 0)
			} else if !hasPrefix(pt, vt) {
				addRuns(append(append([]string(nil), vt...), pt...), len(vt))
			}
		}
		addRuns(pt, from)
	}
	return out
}

func hasPrefix(s, p []string) bool {
	if len(p) == 0 || len(p) > len(s) {
		return false
	}
	for i := range p {
		if s[i] != p[i] {
			return false
		}
	}
	return true
}

// BareVendor drops a company suffix from a CNA vendor name, so that
// "tenable,_inc." or "Acme Corp." also matches a "tenable" or "acme" filter.
func BareVendor(v string) string {
	s := strings.ToLower(strings.TrimSpace(v))
	for {
		t := strings.TrimRight(s, "., _")
		cut := false
		for _, suf := range companySuffixes {
			for _, sep := range []string{",", "_", " "} {
				if strings.HasSuffix(t, sep+suf) {
					t, cut = strings.TrimRight(strings.TrimSuffix(t, sep+suf), "., _"), true
					break
				}
			}
			if cut {
				break
			}
		}
		if !cut || t == "" {
			return s
		}
		s = t
	}
}

var companySuffixes = []string{"inc", "incorporated", "corp", "corporation", "co", "company", "ltd", "limited", "llc", "gmbh", "ag", "se", "sa", "s.a", "bv", "b.v", "nv", "plc", "pty", "oy", "ab", "srl", "spa", "kk"}
