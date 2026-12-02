package auth

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The cases web/src/lib/passwordPolicy.ts must answer the same way
// (web/scripts/mail-check.mjs runs the same table).
var policyCases = []struct {
	pw      string
	avoid   []string
	problem string // "" = accepted
}{
	{"123456789", nil, "too_short"},
	{"Passwort2026!", nil, "common"},
	{"P4ssw0rd!!", nil, "common"},
	{"!sommer2026", nil, "common"},
	{"Schmetterling", nil, "common"},
	{"1234567890", nil, "sequence"},
	{"0987654321", nil, "sequence"},
	{"qwertzuiop", nil, "common"},
	{"poiuztrewq", nil, "sequence"},
	{"abcdefghijk", nil, "sequence"},
	{"1q2w3e4r5t", nil, "sequence"},
	{"aaaaaaaaaaaa", nil, "repeated"},
	{"abcabcabcabc", nil, "repeated"},
	{"1212121212", nil, "repeated"},
	{"aabbaabbaabb", nil, "repeated"},
	{"marie.kurz!2024", []string{"marie.kurz@uplance.cloud"}, "personal"},
	{"lebenslauf-1234-5678", []string{"1234-5678-9012"}, "personal"},
	{"correct horse battery", nil, ""},
	{"Sommerregen am Fluss", nil, ""},
	{"tR7#vQ9!mZ2p", nil, ""},
	{"blauer-Elefant-47", []string{"anna@uplance.cloud", "Ann"}, ""},
	{"cloudy-mornings-7", []string{"anna@uplance.cloud"}, ""},
}

func TestPasswordPolicy(t *testing.T) {
	for _, c := range policyCases {
		err := CheckPassword(c.pw, c.avoid...)
		var w *WeakPasswordError
		got := ""
		if errors.As(err, &w) {
			got = w.Problem
		} else if err != nil {
			t.Fatalf("%q: %v", c.pw, err)
		}
		if got != c.problem {
			t.Errorf("%q: got %q, want %q", c.pw, got, c.problem)
		}
		if err != nil && (!errors.Is(err, ErrWeakPassword) || err.Error() == "") {
			t.Errorf("%q: error %v is not a readable ErrWeakPassword", c.pw, err)
		}
	}
	if err := CheckPassword(strings.Repeat("ab cd ef ", 120)); err == nil {
		t.Error("over MaxPasswordBytes accepted")
	}
}

// The browser's copy of the list is this list.
func TestCommonPasswordsMatchWebApp(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "lib", "commonPasswords.ts"))
	if err != nil {
		t.Skip("web sources not here")
	}
	var web []string
	for _, m := range regexp.MustCompile(`"([^"]+)"`).FindAllStringSubmatch(string(b), -1) {
		web = append(web, m[1])
	}
	var ours []string
	for w := range commonPasswords {
		ours = append(ours, w)
	}
	slices.Sort(web)
	slices.Sort(ours)
	if !slices.Equal(web, ours) {
		t.Errorf("web/src/lib/commonPasswords.ts differs from common_passwords.txt (%d vs %d entries): regenerate it", len(web), len(ours))
	}
}
