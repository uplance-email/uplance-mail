package logip

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestAttrHiddenByDefault(t *testing.T) {
	SetEnabled(false)
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	log.Info("login", "user", 7, Attr("ip", "203.0.113.9"))
	if strings.Contains(buf.String(), "203.0.113.9") || strings.Contains(buf.String(), "ip=") {
		t.Fatalf("address logged: %s", buf.String())
	}
	SetEnabled(true)
	defer SetEnabled(false)
	buf.Reset()
	log.Info("login", "user", 7, Attr("ip", "203.0.113.9"))
	if !strings.Contains(buf.String(), "ip=203.0.113.9") {
		t.Fatalf("dev switch: %s", buf.String())
	}
}

func TestHELO(t *testing.T) {
	SetEnabled(false)
	for in, want := range map[string]string{
		"mail.example.com": "mail.example.com", "[192.0.2.1]": Masked, "192.0.2.1": Masked,
		"[IPv6:2001:db8::1]": Masked, "2001:db8::1": Masked, "": "",
	} {
		if got := HELO(in); got != want {
			t.Errorf("HELO(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScrub(t *testing.T) {
	for in, want := range map[string]string{
		"Service unavailable; client host [192.0.2.1] blocked using zen": "Service unavailable; client host [[address]] blocked using zen",
		"from 2001:db8::7 too often.":                                    "from [address] too often.",
		"version 1.2.3 and time 12:30":                                   "version 1.2.3 and time 12:30",
		"no address here":                                                "no address here",
		"ends with 198.51.100.7.":                                        "ends with [address].",
		"read tcp 172.18.0.2:25->203.0.113.5:51234: i/o timeout":         "read tcp [address]:25->[address]:51234: i/o timeout",
		"dial [2001:db8::5]:25 failed":                                   "dial [[address]]:25 failed",
	} {
		if got := Scrub(in); got != want {
			t.Errorf("Scrub(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHandlerScrubs(t *testing.T) {
	SetEnabled(false)
	var buf bytes.Buffer
	log := slog.New(Handler(slog.NewJSONHandler(&buf, nil))).With("peer", "198.51.100.9")
	log.Warn("receiving from 203.0.113.5 failed", "err", errors.New("read tcp 172.18.0.2:25->203.0.113.5:51234: i/o timeout"),
		"addr", netip.MustParseAddr("2001:db8::9"), slog.Group("g", "x", "192.0.2.3"), "n", 7)
	out := buf.String()
	for _, ip := range []string{"198.51.100.9", "203.0.113.5", "172.18.0.2", "2001:db8::9", "192.0.2.3"} {
		if strings.Contains(out, ip) {
			t.Errorf("%s logged: %s", ip, out)
		}
	}
	if !strings.Contains(out, `"n":7`) || !strings.Contains(out, "i/o timeout") {
		t.Errorf("other values changed: %s", out)
	}
	SetEnabled(true)
	defer SetEnabled(false)
	buf.Reset()
	slog.New(Handler(slog.NewJSONHandler(&buf, nil))).Info("x", "ip", "203.0.113.5")
	if !strings.Contains(buf.String(), "203.0.113.5") {
		t.Errorf("dev switch: %s", buf.String())
	}
}

// Addresses glued to a prefix or a suffix (audit L6) are found too, while
// timestamps and version strings stay as they are.
func TestScrubGluedAddresses(t *testing.T) {
	SetEnabled(false)
	for in, want := range map[string]string{
		"client:1.2.3.4":            "client:[address]",
		"ip:2001:db8::1":            "ip:[address]",
		"rip:203.0.113.9 port 25":   "rip:[address] port 25",
		"host ab1.2.3.4":            "host ab[address]",
		"addr 1.2.3.4abc":           "addr [address]abc",
		"from 0x1.2.3.4":            "from 0x[address]",
		"peer=[::ffff:1.2.3.4]:25":  "peer=[[address]]:25",
		"fe80::1%eth0":              "[address]%eth0",
		"1.2.3.4/32":                "[address]/32",
		"via 1.2.3.4.":              "via [address].",
		"client:1.2.3.4:25":         "client:[address]:25",
		"at 12:34:56 and 01:02":     "at 12:34:56 and 01:02",
		"go1.22.3 v1.2.3 1.2.3.4.5": "go1.22.3 v1.2.3 1.2.3.4.5",
		"2026-11-26T12:34:56.789Z":  "2026-11-26T12:34:56.789Z",
		"sha deadbeef:cafe":         "sha deadbeef:cafe",
		"1234.5.6.7":                "1234.5.6.7",
	} {
		if got := Scrub(in); got != want {
			t.Errorf("Scrub(%q) = %q, want %q", in, got, want)
		}
	}
}

// Slices, maps and structs (values of kind Any that are neither an error nor
// a Stringer) are scrubbed too (re-audit L7); plain numbers, booleans,
// durations and times keep their kind.
func TestHandlerScrubsComposites(t *testing.T) {
	SetEnabled(false)
	var buf bytes.Buffer
	log := slog.New(Handler(slog.NewJSONHandler(&buf, nil)))
	log.Info("x", "s", "203.0.113.7", "ip", net.ParseIP("203.0.113.8"))
	log.Info("y", "slice", []string{"203.0.113.9"}, "ips", []net.IP{net.ParseIP("203.0.113.10")},
		"m", map[string]string{"peer": "203.0.113.11:25"}, "st", struct{ Addr string }{"203.0.113.12"},
		"raw", []byte("203.0.113.13"), "ap", &struct{ IP netip.Addr }{netip.MustParseAddr("2001:db8::13")},
		"n", 7, "ok", true, "d", 2*time.Second, "at", time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), "nil", nil)
	out := buf.String()
	for _, ip := range []string{"203.0.113.7", "203.0.113.8", "203.0.113.9", "203.0.113.10", "203.0.113.11",
		"203.0.113.12", "203.0.113.13", "2001:db8::13"} {
		if strings.Contains(out, ip) {
			t.Errorf("address %s survived the scrubber: %s", ip, out)
		}
	}
	for _, want := range []string{`"n":7`, `"ok":true`, `"d":2000000000`, `"at":"2026-11-26T12:00:00Z"`, `"nil":null`,
		`"m":"{\"peer\":\"[address]:25\"}"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s: %s", want, out)
		}
	}
}
