package store

import (
	"errors"
	"strings"
	"testing"
)

// Internationalized addresses (RFC 6531): a UTF-8 local part is recognised,
// an IDN domain gets its A-label and the local part keeps its case.
func TestInternationalAddresses(t *testing.T) {
	for _, tc := range []struct {
		addr string
		utf8 bool
	}{
		{"anna@example.test", false},
		{"anna@bücher.example", false}, // IDN domain only: has an ASCII form
		{"jörg@example.test", true},
		{"用户@例子.广告", true},
		{"no-at-sign-ü", true},
		{"", false},
	} {
		if got := UTF8LocalPart(tc.addr); got != tc.utf8 {
			t.Errorf("UTF8LocalPart(%q) = %v", tc.addr, got)
		}
	}

	for _, tc := range []struct{ in, want string }{
		{"Info@Bücher.Example", "Info@xn--bcher-kva.example"},
		{"Jörg@EXAMPLE.test", "Jörg@example.test"},
		{" a@xn--bcher-kva.example ", "a@xn--bcher-kva.example"},
	} {
		if got, err := ASCIIDomainAddress(tc.in); err != nil || got != tc.want {
			t.Errorf("ASCIIDomainAddress(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "@example.test", "a@", "a@exa mple.test"} {
		if _, err := ASCIIDomainAddress(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("ASCIIDomainAddress(%q): %v, want ErrInvalid", bad, err)
		}
	}

	// SplitAddress (delivery, lookups) compares by the A-label as well.
	if l, d, err := SplitAddress("Jörg@Bücher.Example"); err != nil || l != "jörg" || d != "xn--bcher-kva.example" {
		t.Errorf("SplitAddress: %q %q %v", l, d, err)
	}
}

// SendableLocalPart: printable ASCII without specials, or valid UTF-8
// without controls, spaces or invisible formatting; at most 64 octets.
func TestSendableLocalPart(t *testing.T) {
	for _, ok := range []string{"anna", "o'brien+tag", "jörg", "用户", "a\u200db", strings.Repeat("ö", 32), strings.Repeat("a", 64)} {
		if !SendableLocalPart(ok) {
			t.Errorf("SendableLocalPart(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "a b", "a\tb", "a\"b", "a@b", "a<b", "a,b", "j\u00a0rg", "a\u202eb", "a\u2066b", "a\u0085b",
		"a\x7fb", "\xff", "a\ufeffb", strings.Repeat("ö", 33), strings.Repeat("a", 65)} {
		if SendableLocalPart(bad) {
			t.Errorf("SendableLocalPart(%q) = true", bad)
		}
	}
}
