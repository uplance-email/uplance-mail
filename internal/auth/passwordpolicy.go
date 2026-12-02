package auth

import (
	_ "embed"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The password policy for new passwords (web/src/lib/passwordPolicy.ts is
// the same, for sign-in v2 where only the browser sees the password; both
// return the same problem codes). No composition rules (NIST SP 800-63B):
//
//	too_short  fewer than MinPasswordLength characters (code points)
//	too_long   more than MaxPasswordBytes bytes
//	common     a common password (common_passwords.txt) after lowercasing,
//	           cutting digits and symbols off both ends and undoing letter swaps
//	sequence   a run on the keyboard or of letters or digits (1234567890, qwertzuiop)
//	repeated   a short unit repeated (aaaaaaaaaa, abcabcabca) or fewer than 4 different characters
//	personal   contains a part of the account's address (before the @), number or name
//
// Existing passwords are never checked: only setting one is.

//go:embed common_passwords.txt
var commonPasswordsTxt string

var commonPasswords = func() map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Split(commonPasswordsTxt, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			m[l] = true
		}
	}
	return m
}()

// WeakPasswordError is a new password the policy refuses; errors.Is(err,
// ErrWeakPassword) holds for it.
type WeakPasswordError struct {
	Problem string // too_short | too_long | common | sequence | repeated | personal
}

var weakMessages = map[string]string{
	"too_short": "The password needs at least 10 characters. A few words in a row are easy to remember.",
	"too_long":  "The password is too long.",
	"common":    "This password is too common. Choose something nobody would guess.",
	"sequence":  "This password is a sequence on the keyboard or of letters or digits.",
	"repeated":  "This password repeats itself. Use more different characters.",
	"personal":  "The password must not contain your address, account number or name.",
}

func (e *WeakPasswordError) Error() string        { return weakMessages[e.Problem] }
func (e *WeakPasswordError) Is(target error) bool { return target == ErrWeakPassword }

// sequences: a new password that is a piece of one of these (or of one
// reversed) is a sequence.
var sequences = func() []string {
	base := []string{
		"01234567890", "abcdefghijklmnopqrstuvwxyz",
		"qwertyuiopasdfghjklzxcvbnm", "qwertzuiopasdfghjklyxcvbnm", "azertyuiopqsdfghjklmwxcvbn",
		"1q2w3e4r5t6y7u8i9o0p", "1q2w3e4r5t6z7u8i9o0p", "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",
		"1qay2wsx3edc4rfv5tgb6zhn7ujm8ik9ol0p", "qazwsxedcrfvtgbyhnujmikolp", "!@#$%^&*()_+", "!\"§$%&/()=?",
	}
	out := append([]string{}, base...)
	for _, s := range base {
		r := []rune(s)
		for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
			r[i], r[j] = r[j], r[i]
		}
		out = append(out, string(r))
	}
	return out
}()

var leet = strings.NewReplacer("0", "o", "1", "i", "3", "e", "4", "a", "5", "s", "7", "t", "@", "a", "$", "s", "!", "i")

// trimEnds cuts everything but letters off both ends.
func trimEnds(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return !unicode.IsLetter(r) })
}

// CheckPassword checks a new password against the policy. avoid are the
// account's own words (address, account number, name); of an address only
// the part before the @ counts (the domain is everyone's), and parts shorter
// than 4 characters are ignored.
func CheckPassword(pw string, avoid ...string) error {
	if len(pw) > MaxPasswordBytes {
		return &WeakPasswordError{"too_long"}
	}
	if utf8.RuneCountInString(pw) < MinPasswordLength {
		return &WeakPasswordError{"too_short"}
	}
	lower := strings.ToLower(pw)
	for _, c := range []string{lower, leet.Replace(lower), trimEnds(lower), leet.Replace(trimEnds(lower))} {
		if commonPasswords[c] {
			return &WeakPasswordError{"common"}
		}
	}
	for _, s := range sequences {
		if strings.Contains(s, lower) {
			return &WeakPasswordError{"sequence"}
		}
	}
	if repeats(lower) {
		return &WeakPasswordError{"repeated"}
	}
	for _, a := range avoid {
		if at := strings.LastIndexByte(a, '@'); at >= 0 {
			a = a[:at]
		}
		for _, part := range strings.FieldsFunc(strings.ToLower(a), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
			if utf8.RuneCountInString(part) >= 4 && strings.Contains(lower, part) {
				return &WeakPasswordError{"personal"}
			}
		}
	}
	return nil
}

// repeats: fewer than 4 different characters, or a unit of up to 4
// characters repeated over the whole password.
func repeats(s string) bool {
	r := []rune(s)
	distinct := map[rune]bool{}
	for _, c := range r {
		distinct[c] = true
	}
	if len(distinct) < 4 {
		return true
	}
	for k := 1; k <= 4 && k < len(r); k++ {
		same := true
		for i := k; i < len(r); i++ {
			if r[i] != r[i%k] {
				same = false
				break
			}
		}
		if same {
			return true
		}
	}
	return false
}
