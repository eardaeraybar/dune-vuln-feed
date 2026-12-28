package account

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Password rules follow NIST SP 800-63B-4, section 3.1.1.2: at least 15
// characters (the password is the only factor here), any characters, a
// blocklist of common and expected passwords, no rules about character types
// and no periodic change. A change is forced only for a one-time password, or
// when a password that signs in no longer meets these rules.
const (
	MinPassword = 15
	maxPassword = 256
)

// commonPasswords are the entries of at least MinPassword characters in the
// SecLists (MIT) copies of the 10-million breach corpus (top million) and the
// NCSC top 100k, lower-cased. Shorter ones fail the length rule anyway.
//
//go:embed common_passwords.txt
var commonPasswords string

var commonSet = sync.OnceValue(func() map[string]bool {
	m := map[string]bool{}
	for _, p := range strings.Split(strings.TrimSpace(commonPasswords), "\n") {
		m[p] = true
	}
	return m
})

// expectedWords make a guessable password when it holds nothing else, however
// many digits and symbols pad it: "Password-2026!!", "dune.dune.dune".
var expectedWords = []string{"password", "passwort", "passw", "parola", "sifre", "şifre", "qwerty", "welcome", "letmein", "admin", "administrator", "user", "login", "dune", "vulnfeed", "vulnerability", "intelligence"}

// normalizePassword makes the same text typed on different systems the same
// password.
func normalizePassword(pw string) string { return norm.NFC.String(pw) }

// ValidatePassword returns why a password cannot be used, or nil.
func ValidatePassword(username, pw string) error {
	if !utf8.ValidString(pw) {
		return errors.New("the password contains invalid characters")
	}
	pw = normalizePassword(pw)
	n := utf8.RuneCountInString(pw)
	if n < MinPassword {
		return fmt.Errorf("use at least %d characters; a few unrelated words are easy to remember", MinPassword)
	}
	if n > maxPassword {
		return fmt.Errorf("use at most %d characters", maxPassword)
	}
	low := strings.ToLower(pw)
	switch {
	case commonSet()[low]:
		return errors.New("this password is on a list of leaked or common passwords; choose a different one, for example a few unrelated words")
	case repeats(low) || sequence(low):
		return errors.New("this password is a simple repeat or sequence and easy to guess; choose a different one, for example a few unrelated words")
	case onlyExpected(username, low):
		return errors.New("this password is only the username, the product name or a common word with padding; choose a different one, for example a few unrelated words")
	}
	return nil
}

// repeats reports whether the whole password is one shorter piece repeated.
func repeats(pw string) bool {
	return strings.Index((pw + pw)[1:], pw) < len(pw)-1
}

// sequence reports a run such as "123456789012345" or "abcdefghijklmnop".
func sequence(pw string) bool {
	r := []rune(pw)
	for _, step := range []rune{1, -1} {
		ok := true
		for i := 1; i < len(r) && ok; i++ {
			wrap := step == 1 && r[i-1] == '9' && r[i] == '0' || step == -1 && r[i-1] == '0' && r[i] == '9'
			ok = r[i]-r[i-1] == step || wrap
		}
		if ok {
			return true
		}
	}
	return false
}

// onlyExpected reports whether the letters of the password are nothing but
// expected words and parts of the username. A password without letters is
// judged by the other checks.
func onlyExpected(username, low string) bool {
	letters := func(s string) string {
		return strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) {
				return r
			}
			return -1
		}, s)
	}
	words := append([]string{letters(username)}, expectedWords...)
	for _, p := range strings.FieldsFunc(username, func(r rune) bool { return !unicode.IsLetter(r) }) {
		words = append(words, p)
	}
	text := letters(low)
	if text == "" {
		return false
	}
	// reach[i]: the first i bytes are made of expected words.
	reach := make([]bool, len(text)+1)
	reach[0] = true
	for i := range text {
		if !reach[i] {
			continue
		}
		for _, w := range words {
			if len(w) >= 3 && strings.HasPrefix(text[i:], w) {
				reach[i+len(w)] = true
			}
		}
	}
	return reach[len(text)]
}

// TempPassword is a random one-time password: 20 URL-safe characters with 120
// bits from the system's random generator.
func TempPassword() string {
	b := make([]byte, 15)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// RequireStrong makes the user choose a new password when the one that just
// signed in does not meet the rules, and reports whether it did. Only the
// hash is stored, so this is the one moment the password can be checked.
func (s Store) RequireStrong(ctx context.Context, u User, pw string) (bool, error) {
	if u.MustChange || ValidatePassword(u.Username, pw) == nil {
		return false, nil
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE users SET must_change=1 WHERE id=?`, u.ID)
	return err == nil, err
}
