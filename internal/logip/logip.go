// Package logip keeps client IP addresses out of the process log.
//
// Container logs end up on disk, so log lines must not name the address of
// a client (browser, mail app) or of a connecting mail server. Code that
// would like to log one passes it through Attr (or HELO for an SMTP greeting
// name, which may be an address literal): by default the attribute is
// dropped (masked for HELO). As a safety net the process logger is wrapped
// in Handler, which replaces any address left in a message, a string, an
// error, a Stringer ("read tcp a:25->b:51234: ...") or a slice, map or
// struct (logged as JSON text) with "[address]".
//
// For debugging on a development machine, UPLANCEMAIL_DEV_LOG_CLIENT_IPS=1
// puts the addresses back into the log. Leave it unset in production.
package logip

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
)

// EnvDevLogClientIPs is the switch (off unless set to "1").
const EnvDevLogClientIPs = "UPLANCEMAIL_DEV_LOG_CLIENT_IPS"

var enabled atomic.Bool

func init() { enabled.Store(strings.TrimSpace(os.Getenv(EnvDevLogClientIPs)) == "1") }

// Enabled reports whether client addresses may be logged.
func Enabled() bool { return enabled.Load() }

// SetEnabled changes the switch (tests).
func SetEnabled(on bool) { enabled.Store(on) }

// Attr is slog.String(key, ip) while the switch is on, else an empty
// attribute, which slog handlers skip.
func Attr(key, ip string) slog.Attr {
	if !enabled.Load() || ip == "" {
		return slog.Attr{}
	}
	return slog.String(key, ip)
}

// Masked is the placeholder for a hidden address literal.
const Masked = "[address literal]"

// HELO returns an SMTP greeting name fit for a log: address literals
// ("[192.0.2.1]", "[IPv6:...]") and bare addresses become Masked unless the
// switch is on; host names pass unchanged.
func HELO(h string) string {
	h = strings.TrimSpace(h)
	if h == "" || enabled.Load() || !IsAddressLiteral(h) {
		return h
	}
	return Masked
}

// IsAddressLiteral reports whether an SMTP greeting name is an IP address,
// bracketed or bare.
func IsAddressLiteral(h string) bool {
	h = strings.TrimSpace(h)
	if strings.HasPrefix(h, "[") || strings.Contains(h, ":") {
		return true
	}
	if h != "" && strings.Trim(h, "0123456789.") == "" {
		return true
	}
	_, err := netip.ParseAddr(h)
	return err == nil
}

// Text is free text for a log line (an SMTP reply, an error): unchanged
// while the switch is on, else with addresses replaced (Scrub).
func Text(s string) string {
	if enabled.Load() {
		return s
	}
	return Scrub(s)
}

// Scrub replaces every IPv4 or IPv6 address in free text (an SMTP reply, an
// error message) with "[address]".
func Scrub(s string) string {
	if !strings.ContainsAny(s, ".:") {
		return s
	}
	var b strings.Builder
	i := 0
	for i < len(s) {
		j := i
		for j < len(s) && isAddrChar(s[j]) {
			j++
		}
		if j > i {
			b.WriteString(scrubToken(s[i:j]))
			i = j
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// scrubToken masks the addresses in one run of hex digits, dots and colons.
// Usually the run is the address itself; else an address may be glued to a
// prefix ("ip:2001:db8::1", "rip:203.0.113.9", "ab1.2.3.4") or a suffix
// ("1.2.3.4abc"), which the IPv6 suffix search and the IPv4 scan find.
func scrubToken(tok string) string {
	addr := strings.TrimRight(tok, ".:")
	if looksLikeAddr(addr) {
		out := "[address]"
		if ap, err := netip.ParseAddrPort(addr); err == nil {
			out += ":" + strconv.Itoa(int(ap.Port())) // the port says which service, not who
		}
		return out + tok[len(addr):]
	}
	// IPv6 after a prefix that ends in ':' ("ip:2001:db8::1"): try every
	// start right after a colon, longest candidate first.
	for k := 1; k < len(addr); k++ {
		if addr[k-1] != ':' {
			continue
		}
		cand := addr[k:]
		if strings.Count(cand, ":") < 2 {
			break
		}
		if a, err := netip.ParseAddr(cand); err == nil && a.Is6() {
			return tok[:k] + "[address]" + tok[len(addr):]
		}
	}
	return scrubIPv4(tok)
}

// scrubIPv4 masks dotted quads inside tok. A quad must not continue a
// longer dotted number on either side, so version strings ("1.2.3.4.5")
// stay as they are.
func scrubIPv4(tok string) string {
	if strings.Count(tok, ".") < 3 {
		return tok
	}
	var b strings.Builder
	last := 0
	for i := 0; i < len(tok); i++ {
		if !isDigit(tok[i]) || i > 0 && (isDigit(tok[i-1]) || tok[i-1] == '.') {
			continue
		}
		end := dottedQuadEnd(tok, i)
		if end < 0 || end < len(tok) && (isDigit(tok[end]) || tok[end] == '.' && end+1 < len(tok) && isDigit(tok[end+1])) {
			continue
		}
		if _, err := netip.ParseAddr(tok[i:end]); err != nil {
			continue
		}
		b.WriteString(tok[last:i])
		b.WriteString("[address]")
		last, i = end, end-1
	}
	if last == 0 {
		return tok
	}
	b.WriteString(tok[last:])
	return b.String()
}

// dottedQuadEnd returns the end of "d.d.d.d" (1-3 digits each) at tok[i:],
// or -1.
func dottedQuadEnd(tok string, i int) int {
	for part := 0; part < 4; part++ {
		if part > 0 {
			if i >= len(tok) || tok[i] != '.' {
				return -1
			}
			i++
		}
		n := 0
		for i < len(tok) && isDigit(tok[i]) {
			i++
			n++
		}
		if n == 0 || n > 3 {
			return -1
		}
	}
	return i
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isAddrChar(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '.' || c == ':'
}

// looksLikeAddr reports whether t (hex digits, dots and colons) is an IP
// address, or an IPv4 address with a port.
func looksLikeAddr(t string) bool {
	if strings.Count(t, ".") < 3 && strings.Count(t, ":") < 2 {
		return false
	}
	if _, err := netip.ParseAddr(t); err == nil {
		return true
	}
	_, err := netip.ParseAddrPort(t)
	return err == nil
}

// ---------------------------------------------------------------- slog handler

// Handler wraps h so that, while the switch is off, every IP address in a
// record's message and in its string, error and Stringer values is replaced
// with "[address]" (see Scrub). Other kinds pass unchanged.
func Handler(h slog.Handler) slog.Handler { return scrubHandler{h} }

type scrubHandler struct{ h slog.Handler }

func (x scrubHandler) Enabled(ctx context.Context, l slog.Level) bool { return x.h.Enabled(ctx, l) }

func (x scrubHandler) Handle(ctx context.Context, r slog.Record) error {
	if enabled.Load() {
		return x.h.Handle(ctx, r)
	}
	out := slog.NewRecord(r.Time, r.Level, Scrub(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(scrubAttr(a))
		return true
	})
	return x.h.Handle(ctx, out)
}

func (x scrubHandler) WithAttrs(as []slog.Attr) slog.Handler {
	if !enabled.Load() {
		clean := make([]slog.Attr, len(as))
		for i, a := range as {
			clean[i] = scrubAttr(a)
		}
		as = clean
	}
	return scrubHandler{x.h.WithAttrs(as)}
}

func (x scrubHandler) WithGroup(name string) slog.Handler { return scrubHandler{x.h.WithGroup(name)} }

func scrubAttr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, Scrub(v.String()))
	case slog.KindGroup:
		group := v.Group()
		clean := make([]slog.Attr, len(group))
		for i, g := range group {
			clean[i] = scrubAttr(g)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(clean...)}
	case slog.KindAny:
		switch x := v.Any().(type) {
		case error:
			return slog.String(a.Key, Scrub(x.Error()))
		case fmt.Stringer:
			return slog.String(a.Key, Scrub(x.String()))
		case nil:
		case []byte:
			return slog.String(a.Key, Scrub(string(x)))
		default:
			// Slices, maps, structs: an address can sit anywhere inside, so
			// they are logged as their (scrubbed) JSON text.
			b, err := json.Marshal(x)
			if err != nil {
				return slog.String(a.Key, Scrub(fmt.Sprint(x)))
			}
			return slog.String(a.Key, Scrub(string(b)))
		}
	}
	return slog.Attr{Key: a.Key, Value: v}
}
