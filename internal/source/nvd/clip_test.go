package nvd

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClipTitle(t *testing.T) {
	short := "Buffer overflow in foo"
	if got := clipTitle(short); got != short {
		t.Errorf("short title changed: %q", got)
	}
	for _, word := range []string{"overflow ", "taşması ", "溢出漏洞 "} {
		long := strings.Repeat(word, 40)
		got := clipTitle(long)
		if !utf8.ValidString(got) {
			t.Fatalf("%q: invalid UTF-8", word)
		}
		if n := utf8.RuneCountInString(got); n > 140 {
			t.Errorf("%q: %d runes", word, n)
		}
		if !strings.HasSuffix(got, "…") || strings.HasSuffix(got, " …") {
			t.Errorf("%q: bad ending %q", word, got[len(got)-12:])
		}
		// Cut at a word boundary: what is kept is whole words.
		if body := strings.TrimSuffix(got, "…"); !strings.HasPrefix(long, body+" ") {
			t.Errorf("%q: not cut at a word boundary: %q", word, body)
		}
	}
	// No space after rune 60: cut hard at 139 runes.
	got := clipTitle(strings.Repeat("x", 200))
	if utf8.RuneCountInString(got) != 140 {
		t.Errorf("hard cut length %d", utf8.RuneCountInString(got))
	}
}
