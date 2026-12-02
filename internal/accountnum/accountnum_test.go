package accountnum

import (
	"strings"
	"testing"
)

func TestNewIsCanonicalAndRandom(t *testing.T) {
	seen := map[string]bool{}
	counts := map[rune]int{}
	for range 2000 {
		n := New()
		if len(n) != Length || !Valid(n) {
			t.Fatalf("New() = %q: not a canonical account number", n)
		}
		if strings.ContainsAny(n, "ILOU") {
			t.Fatalf("New() = %q uses an ambiguous letter", n)
		}
		if seen[n] {
			t.Fatalf("New() repeated %q", n)
		}
		seen[n] = true
		for _, r := range n {
			counts[r]++
		}
	}
	if len(counts) != len(Alphabet) {
		t.Fatalf("2000 numbers used %d of %d symbols", len(counts), len(Alphabet))
	}
	// 68000 symbols, 2125 expected each: a broken generator is far off.
	for r, c := range counts {
		if c < 1700 || c > 2600 {
			t.Errorf("symbol %c appeared %d times", r, c)
		}
	}
}

func TestNormalize(t *testing.T) {
	n := New()
	f := Format(n)
	cases := map[string]bool{
		n:                               true,
		strings.ToLower(n):              true,
		f:                               true,
		strings.ReplaceAll(f, " ", "-"): true,
		"  " + strings.ToLower(f) + " ": true,
		n[:Length-1]:                    false,
		n + "0":                         false,
		n[:Length-1] + "U":              false,
		n[:Length-1] + "!":              false,
		"":                              false,
		"user@example.com":              false,
		strings.Repeat(" ", 200) + n:    false,
		n[:Length-1] + "é":              false,
		strings.ReplaceAll(f, " ", " "): true,
	}
	for in, want := range cases {
		got, ok := Normalize(in)
		if ok != want {
			t.Errorf("Normalize(%q) ok = %v, want %v", in, ok, want)
			continue
		}
		if ok && got != n {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, n)
		}
	}
	// Crockford decoding: I and L read as 1, O as 0.
	want := strings.Repeat("1", 10) + strings.Repeat("0", 24)
	if got, ok := Normalize(strings.Repeat("iL", 5) + strings.Repeat("o", 12) + strings.Repeat("O", 12)); !ok || got != want {
		t.Errorf("Normalize(ambiguous letters) = %q, %v; want %q", got, ok, want)
	}
}

func TestFormat(t *testing.T) {
	n := "0123456789ABCDEFGHJKMNPQRSTVWXYZ01"
	want := "01234 56789 ABCDE FGHJK MNPQR STVWX YZ01"
	if got := Format(n); got != want {
		t.Fatalf("Format = %q, want %q", got, want)
	}
	if got := Format(strings.ToLower(want)); got != want {
		t.Fatalf("Format(lower grouped) = %q", got)
	}
	if got := Format("not a number"); got != "not a number" {
		t.Fatalf("Format(garbage) = %q", got)
	}
}

func TestPrefix(t *testing.T) {
	for in, want := range map[string]string{"abcd": "ABCD", "ab-cd e": "ABCDE", "o1l": "011"} {
		if got, ok := Prefix(in); !ok || got != want {
			t.Errorf("Prefix(%q) = %q, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "a@b", "uuuu", strings.Repeat("A", Length+1)} {
		if _, ok := Prefix(in); ok {
			t.Errorf("Prefix(%q) accepted", in)
		}
	}
}
