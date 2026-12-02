// Package srs implements the Sender Rewriting Scheme for forwarded mail:
// the envelope sender of a forwarded message is rewritten into an address
// of the forwarding domain (so SPF passes at the next hop) from which
// bounces can be routed back to the original sender.
//
//	SRS0=<hash>=<tt>=<orig-domain>=<orig-local>@<forwarding domain>
//	SRS1=<hash>=<first forwarder>==<hash>=<tt>=<orig-domain>=<orig-local>@<forwarding domain>
//
// The hash is an HMAC-SHA256 over the lowercased fields (8 base32 chars, so
// it survives case-folding by other MTAs); tt is the day number modulo 1024.
// Addresses older than MaxAge are refused. The package is pure (no I/O):
// outbound may use it for alias forwards with the same secret.
package srs

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"strings"
	"time"
)

// MaxAge is how long a rewritten address stays valid for bounces.
const MaxAge = 21 * 24 * time.Hour

var (
	ErrNotSRS    = errors.New("srs: not an SRS address")
	ErrBadHash   = errors.New("srs: hash mismatch")
	ErrExpired   = errors.New("srs: address expired")
	ErrMalformed = errors.New("srs: malformed address")
)

const b32 = "abcdefghijklmnopqrstuvwxyz234567"

var enc = base32.NewEncoding(b32).WithPadding(base32.NoPadding)

// SRS rewrites and reverses addresses with one secret.
type SRS struct {
	secret []byte
	Now    func() time.Time // for tests; time.Now by default
}

// New returns a codec. The secret must stay stable (and private): changing
// it invalidates the addresses handed out in the last MaxAge.
func New(secret []byte) *SRS {
	return &SRS{secret: append([]byte(nil), secret...), Now: time.Now}
}

// IsSRS reports whether a local part is an SRS address.
func IsSRS(local string) bool {
	l := strings.ToLower(local)
	return strings.HasPrefix(l, "srs0=") || strings.HasPrefix(l, "srs1=")
}

func split(addr string) (local, domain string, err error) {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return "", "", ErrMalformed
	}
	return strings.ToLower(addr[:at]), strings.ToLower(addr[at+1:]), nil
}

func (s *SRS) hash(parts ...string) string {
	m := hmac.New(sha256.New, s.secret)
	m.Write([]byte(strings.ToLower(strings.Join(parts, "\x00"))))
	return enc.EncodeToString(m.Sum(nil))[:8]
}

func (s *SRS) day() int { return int(s.Now().Unix()/86400) % 1024 }

func encodeDay(d int) string { return string([]byte{b32[d/32%32], b32[d%32]}) }

func decodeDay(t string) (int, bool) {
	if len(t) != 2 {
		return 0, false
	}
	hi, lo := strings.IndexByte(b32, t[0]), strings.IndexByte(b32, t[1])
	if hi < 0 || lo < 0 {
		return 0, false
	}
	return hi*32 + lo, true
}

// Forward rewrites sender for mail forwarded by domain. The null sender
// stays null; a sender already rewritten by domain itself is kept.
func (s *SRS) Forward(sender, domain string) (string, error) {
	if sender == "" {
		return "", nil
	}
	domain = strings.ToLower(domain)
	local, host, err := split(sender)
	if err != nil {
		return "", err
	}
	if host == domain && IsSRS(local) {
		return local + "@" + host, nil
	}
	switch {
	case strings.HasPrefix(local, "srs0="):
		rest := local[len("srs0"):] // "=hash=tt=domain=local"
		return "SRS1=" + s.hash(host, rest) + "=" + host + "=" + rest + "@" + domain, nil
	case strings.HasPrefix(local, "srs1="):
		parts := strings.SplitN(local[len("srs1="):], "=", 3) // hash, first forwarder, "=hash=tt=..."
		if len(parts) == 3 && parts[1] != "" && strings.HasPrefix(parts[2], "=") {
			return "SRS1=" + s.hash(parts[1], parts[2]) + "=" + parts[1] + "=" + parts[2] + "@" + domain, nil
		}
	}
	tt := encodeDay(s.day())
	return "SRS0=" + s.hash(tt, host, local) + "=" + tt + "=" + host + "=" + local + "@" + domain, nil
}

// Reverse returns where a bounce to addr must go: the original sender for
// SRS0, the first forwarder's SRS0 address for SRS1.
func (s *SRS) Reverse(addr string) (string, error) {
	local, _, err := split(addr)
	if err != nil {
		return "", err
	}
	switch {
	case strings.HasPrefix(local, "srs0="):
		p := strings.SplitN(local[len("srs0="):], "=", 4)
		if len(p) != 4 || p[2] == "" || p[3] == "" {
			return "", ErrMalformed
		}
		if !s.check(p[0], p[1], p[2], p[3]) {
			return "", ErrBadHash
		}
		d, ok := decodeDay(p[1])
		if !ok {
			return "", ErrMalformed
		}
		age := (s.day() - d + 1024) % 1024
		if time.Duration(age)*24*time.Hour > MaxAge {
			return "", ErrExpired
		}
		return p[3] + "@" + p[2], nil
	case strings.HasPrefix(local, "srs1="):
		p := strings.SplitN(local[len("srs1="):], "=", 3)
		if len(p) != 3 || p[1] == "" || !strings.HasPrefix(p[2], "=") {
			return "", ErrMalformed
		}
		if !s.check(p[0], p[1], p[2]) {
			return "", ErrBadHash
		}
		return "srs0" + p[2] + "@" + p[1], nil
	}
	return "", ErrNotSRS
}

func (s *SRS) check(h string, parts ...string) bool {
	return subtle.ConstantTimeCompare([]byte(strings.ToLower(h)), []byte(s.hash(parts...))) == 1
}
