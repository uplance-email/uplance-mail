// Package davcore is the pure part of contacts and calendars: reading and
// writing vCards (the fields the web app edits), editing iCalendar events,
// expanding recurrences, VTIMEZONE generation and .ics import and export.
//
// It has no store, HTTP or crypto dependencies, so the same code runs on the
// server (internal/dav) and in the browser (cmd/davcore-wasm), where sealed
// contacts and calendars are opened and edited (docs/E2EE.md, stage D). The
// JSON API both use is in jsonapi.go.
package davcore

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	// ErrInvalidData: the object is not a valid vCard or iCalendar object.
	ErrInvalidData = errors.New("dav: invalid object data")
	// ErrComponent: the calendar does not accept this component type.
	ErrComponent = errors.New("dav: component type not supported by this calendar")
)

// FieldErrors are the input fields that were refused and why, for the web
// app to show next to each field (the server answers them as 422).
type FieldErrors map[string]string

func (e FieldErrors) Error() string {
	keys := make([]string, 0, len(e))
	for k := range e {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return "dav: invalid fields: " + strings.Join(keys, ", ")
}

// fieldErrors returns bad as an error, nil when it is empty.
func fieldErrors(bad map[string]string) error {
	if len(bad) == 0 {
		return nil
	}
	return FieldErrors(bad)
}

// LimitStr cuts s to at most n bytes without splitting a character.
func LimitStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Clean is a one-line value: control characters (CR, LF, tab, ...) become
// spaces, so none can end up raw in a vCard or iCalendar line.
func Clean(s string, n int) string { return LimitStr(strings.TrimSpace(OneLine(s)), n) }

// OneLine replaces control characters with spaces.
func OneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

// MultiLine is a value that may span lines: CRLF and CR become LF, other
// control characters but tab are dropped.
func MultiLine(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// NoSemi keeps a value from splitting a structured vCard property.
func NoSemi(s string, n int) string { return strings.ReplaceAll(Clean(s, n), ";", ",") }

// TooLong reports whether s has more than n characters (spaces around it do
// not count).
func TooLong(s string, n int) bool { return utf8.RuneCountInString(strings.TrimSpace(s)) > n }

// NewUID is a random UUID (version 4). math/rand/v2 is enough for a unique
// name (its generator is seeded from the system's entropy) and keeps
// crypto/rand out of the browser build.
func NewUID() string {
	var b [16]byte
	binary.LittleEndian.PutUint64(b[:8], rand.Uint64())
	binary.LittleEndian.PutUint64(b[8:], rand.Uint64())
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// ObjectName is the address book member name for a UID (safe characters
// only).
func ObjectName(uid string) string {
	var b strings.Builder
	for _, r := range uid {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if s == "" || len(s) > 200 || s[0] == '.' {
		s = NewUID()
	}
	return s + ".vcf"
}

// ICSObjectName is the calendar member name for a UID.
func ICSObjectName(uid string) string { return strings.TrimSuffix(ObjectName(uid), ".vcf") + ".ics" }
