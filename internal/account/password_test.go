package account

import (
	"strings"
	"testing"
)

func TestValidatePassword(t *testing.T) {
	for _, pw := range []string{
		"correct horse battery staple", // no digits or symbols needed
		"yağmurlu günlerde çay",
		"my name is alice and I like tea", // the username inside is fine
		"şşşğğğıııöööüüç",                 // 15 characters, more bytes
		strings.Repeat("mavi kedi ", 25) + "son",
	} {
		if err := ValidatePassword("alice", pw); err != nil {
			t.Errorf("%q refused: %v", pw, err)
		}
	}
	for pw, want := range map[string]string{
		"fourteen chars":                   "at least 15",
		"şşşğğğıııöööüü":                   "at least 15", // 14 characters, 28 bytes
		"abc" + strings.Repeat("xy1", 100): "at most",
		"QWERTYUIOPASDFGHJKL":              "leaked",
		"123123123123123123":               "repeat",
		"aaaaaaaaaaaaaaaa":                 "repeat",
		"bcdefghijklmnopqrs":               "sequence",
		"alice.surname-2026!!":             "username",
		"Password-2026-!!!":                "common word",
		"dune.dune.admin.1":                "common word",
	} {
		err := ValidatePassword("alice.surname", pw)
		if err == nil || !strings.Contains(err.Error(), want) &&
			!strings.Contains(err.Error(), "leaked") {
			t.Errorf("%q: %v, want %q", pw, err, want)
		}
	}
	if n := len(commonSet()); n < 11000 {
		t.Errorf("blocklist has %d entries", n)
	}
	for range 200 {
		if err := ValidatePassword("alice", TempPassword()); err != nil {
			t.Fatalf("one-time password: %v", err)
		}
	}
}

func TestPasswordNormalization(t *testing.T) {
	composed, decomposed := "g\u00fcnayd\u0131n d\u00fcnya", "gu\u0308nayd\u0131n du\u0308nya"
	h, err := HashPassword(composed)
	if err != nil {
		t.Fatal(err)
	}
	if !checkPassword(h, decomposed) || checkPassword(h, composed+"x") {
		t.Fatal("the same text typed differently must match")
	}
}
