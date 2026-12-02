// Package accountnum generates, normalizes and formats account numbers: the
// random identifier every user signs in to the web app with (Mullvad style,
// no name and no email address needed).
//
// An account number is 34 characters of Crockford's base32 alphabet (digits
// and upper-case letters without I, L, O and U), drawn from crypto/rand:
// 170 random bits, so guessing one is hopeless and two never collide in
// practice (the database enforces uniqueness anyway). The canonical form is
// the bare 34 characters; people see it in groups (Format) and may type it
// in any case, with spaces or dashes, and with I/L or O where 1 or 0 belongs
// (Normalize).
package accountnum

import (
	"crypto/rand"
	"strings"
)

// Length is the number of characters of an account number.
const Length = 34

// Alphabet is Crockford's base32 alphabet: no I, L, O, U.
const Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// GroupSize is the size of the groups Format prints (the last one is shorter).
const GroupSize = 5

// New returns a fresh random account number in canonical form.
func New() string {
	var b [Length]byte
	// rand.Read never fails (Go 1.24+: it crashes the program instead of
	// returning a weak value). 256 is a multiple of 32, so b%32 is uniform.
	_, _ = rand.Read(b[:])
	for i := range b {
		b[i] = Alphabet[b[i]&31]
	}
	return string(b[:])
}

// Normalize turns what a person typed into the canonical form: upper case,
// spaces, tabs and dashes removed, I and L read as 1, O as 0. ok is false if
// the result is not a well-formed account number.
func Normalize(s string) (canonical string, ok bool) {
	if len(s) > 4*Length { // nobody types that much padding
		return "", false
	}
	var b strings.Builder
	b.Grow(Length)
	for _, r := range s {
		switch {
		case r == ' ' || r == '\t' || r == '-' || r == ' ':
			continue
		case r >= 'a' && r <= 'z':
			r -= 'a' - 'A'
		}
		switch r {
		case 'I', 'L':
			r = '1'
		case 'O':
			r = '0'
		}
		if r > 0x7f || strings.IndexByte(Alphabet, byte(r)) < 0 {
			return "", false
		}
		b.WriteRune(r)
	}
	if b.Len() != Length {
		return "", false
	}
	return b.String(), true
}

// Valid reports whether s is an account number in canonical form.
func Valid(s string) bool {
	c, ok := Normalize(s)
	return ok && c == s
}

// Prefix normalizes the beginning of an account number (for searches): the
// same rules as Normalize, any length up to Length. ok is false if s contains
// anything that cannot be part of an account number.
func Prefix(s string) (string, bool) {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == ' ' || r == '\t' || r == '-' || r == ' ':
			continue
		case r >= 'a' && r <= 'z':
			r -= 'a' - 'A'
		}
		switch r {
		case 'I', 'L':
			r = '1'
		case 'O':
			r = '0'
		}
		if r > 0x7f || strings.IndexByte(Alphabet, byte(r)) < 0 {
			return "", false
		}
		b.WriteRune(r)
		if b.Len() > Length {
			return "", false
		}
	}
	return b.String(), b.Len() > 0
}

// Format prints an account number for people: groups of GroupSize separated
// by spaces ("ABCDE FGHJK ... WXYZ"). Input that is not an account number is
// returned unchanged.
func Format(s string) string {
	c, ok := Normalize(s)
	if !ok {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(c); i += GroupSize {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(c[i:min(i+GroupSize, len(c))])
	}
	return b.String()
}
