package inbound

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"uplancemail/internal/store"
)

// settingsKey is the instance setting holding the admin-editable
// configuration as JSON. Fields missing from the stored JSON keep their
// defaults, so new fields need no migration.
const settingsKey = "inbound.settings"

// Environment variables (all optional):
//
//	UPLANCEMAIL_INBOUND_DNS_SERVER  host:port of the DNS resolver for SPF/DKIM/DMARC/DNSBL lookups
//	                                (default: the system resolver). DNSBLs such as Spamhaus refuse
//	                                queries that arrive through public resolvers (8.8.8.8, 1.1.1.1,
//	                                most cloud provider resolvers): point this at a local recursive
//	                                resolver (unbound, knot-resolver) for them to work.
//	UPLANCEMAIL_INBOUND_DNSBL       default DNSBL list "zone[:weight[:reject]],..." used until an admin
//	                                saves settings, e.g. "zen.spamhaus.org:6,bl.spamcop.net:3"
//	UPLANCEMAIL_INBOUND_CLAMD_ADDR  default clamd TCP address, e.g. "127.0.0.1:3310" ("" = no scanning)
const (
	envDNSServer = "UPLANCEMAIL_INBOUND_DNS_SERVER"
	envDNSBL     = "UPLANCEMAIL_INBOUND_DNSBL"
	envClamd     = "UPLANCEMAIL_INBOUND_CLAMD_ADDR"
)

// DNSBL is one DNS block list.
type DNSBL struct {
	Zone   string  `json:"zone"`
	Weight float64 `json:"weight"` // spam score added when the client is listed
	Reject bool    `json:"reject"` // refuse the connection outright when listed
}

// DMARC p=reject handling.
const (
	DMARCActionReject = "reject" // refuse the message (550 5.7.1)
	DMARCActionJunk   = "junk"   // accept into Junk
)

// Settings is the admin-editable inbound configuration.
type Settings struct {
	// Clients in these networks skip connection limits, DNSBL, greylisting,
	// authentication and spam checks (virus scanning still applies).
	TrustedNetworks []string `json:"trustedNetworks"`

	MaxConnectionsPerIP  int   `json:"maxConnectionsPerIp"`  // concurrent sessions per IP (IPv6: per /64); 0 = unlimited
	ConnectionsPerMinute int   `json:"connectionsPerMinute"` // new sessions per IP and minute; 0 = unlimited
	MaxMessageBytes      int64 `json:"maxMessageBytes"`      // 0 = the server limit only
	RejectForgedHELO     bool  `json:"rejectForgedHelo"`     // refuse clients that greet with our own name

	DNSBL []DNSBL `json:"dnsbl"`

	Greylist              bool `json:"greylist"`
	GreylistDelaySeconds  int  `json:"greylistDelaySeconds"`  // minimum wait before a retry is accepted
	GreylistWhitelistDays int  `json:"greylistWhitelistDays"` // how long passed triplets and SPF+DKIM senders skip greylisting

	DMARCReject string `json:"dmarcReject"` // DMARCActionReject or DMARCActionJunk

	JunkScore   float64 `json:"junkScore"`   // file into Junk at or above this score
	RejectScore float64 `json:"rejectScore"` // refuse at or above this score; 0 = never

	ClamdAddr            string `json:"clamdAddr"`            // host:port of clamd; "" = no virus scanning
	VirusTempFailOnError bool   `json:"virusTempFailOnError"` // scanner unreachable/error: 451 (true) or accept unscanned (false)

	trusted []netip.Prefix
}

// DefaultDNSBL is used when neither settings nor UPLANCEMAIL_INBOUND_DNSBL
// say otherwise. Spamhaus answers 127.255.255.x ("query refused") to public
// resolvers; those answers are ignored, never counted as listings.
var DefaultDNSBL = []DNSBL{
	{Zone: "zen.spamhaus.org", Weight: 6},
	{Zone: "bl.spamcop.net", Weight: 3},
	{Zone: "psbl.surriel.com", Weight: 2},
}

func defaultSettings(getenv func(string) string) *Settings {
	s := &Settings{
		TrustedNetworks:       []string{"127.0.0.0/8", "::1/128"},
		MaxConnectionsPerIP:   10,
		ConnectionsPerMinute:  60,
		RejectForgedHELO:      true,
		DNSBL:                 append([]DNSBL(nil), DefaultDNSBL...),
		GreylistDelaySeconds:  300,
		GreylistWhitelistDays: 35,
		DMARCReject:           DMARCActionReject,
		JunkScore:             5,
		RejectScore:           15,
		ClamdAddr:             envClamdAddr(getenv),
		VirusTempFailOnError:  true,
	}
	if v := strings.TrimSpace(getenv(envDNSBL)); v != "" {
		if l, err := parseDNSBLList(v); err == nil {
			s.DNSBL = l
		}
	}
	return s
}

// parseDNSBLList parses "zone[:weight[:reject]],...".
func parseDNSBLList(v string) ([]DNSBL, error) {
	out := []DNSBL{}
	for _, item := range strings.Split(v, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parts := strings.Split(item, ":")
		d := DNSBL{Zone: parts[0], Weight: 3}
		if len(parts) > 1 {
			w, err := strconv.ParseFloat(parts[1], 64)
			if err != nil {
				return nil, fmt.Errorf("dnsbl %q: bad weight", item)
			}
			d.Weight = w
		}
		if len(parts) > 2 {
			d.Reject = parts[2] == "reject"
		}
		out = append(out, d)
	}
	return out, nil
}

// normalize validates s and fills derived fields. It returns field errors
// keyed by JSON name.
func (s *Settings) normalize() map[string]string {
	errs := map[string]string{}
	s.trusted = nil
	for _, n := range s.TrustedNetworks {
		n = strings.TrimSpace(n)
		p, err := netip.ParsePrefix(n)
		if err != nil {
			a, aerr := netip.ParseAddr(n)
			if aerr != nil {
				errs["trustedNetworks"] = "invalid network " + strconv.Quote(n)
				continue
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		s.trusted = append(s.trusted, p.Masked())
	}
	if s.TrustedNetworks == nil {
		s.TrustedNetworks = []string{}
	}
	if s.MaxConnectionsPerIP < 0 || s.MaxConnectionsPerIP > 10000 {
		errs["maxConnectionsPerIp"] = "must be 0-10000"
	}
	if s.ConnectionsPerMinute < 0 || s.ConnectionsPerMinute > 100000 {
		errs["connectionsPerMinute"] = "must be 0-100000"
	}
	if s.MaxMessageBytes < 0 {
		errs["maxMessageBytes"] = "must not be negative"
	}
	if s.DNSBL == nil {
		s.DNSBL = []DNSBL{}
	}
	if len(s.DNSBL) > 20 {
		errs["dnsbl"] = "at most 20 lists"
	}
	for i := range s.DNSBL {
		z := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.DNSBL[i].Zone)), ".")
		if n, err := store.NormalizeDomain(z); err != nil || !strings.Contains(n, ".") {
			errs["dnsbl"] = "invalid zone " + strconv.Quote(s.DNSBL[i].Zone)
		} else {
			s.DNSBL[i].Zone = n
		}
		if s.DNSBL[i].Weight < 0 || s.DNSBL[i].Weight > 100 {
			errs["dnsbl"] = "weight must be 0-100"
		}
	}
	if s.GreylistDelaySeconds < 0 || s.GreylistDelaySeconds > 3600 {
		errs["greylistDelaySeconds"] = "must be 0-3600"
	}
	if s.GreylistWhitelistDays < 1 || s.GreylistWhitelistDays > 365 {
		errs["greylistWhitelistDays"] = "must be 1-365"
	}
	switch s.DMARCReject {
	case DMARCActionReject, DMARCActionJunk:
	default:
		errs["dmarcReject"] = `must be "reject" or "junk"`
	}
	if s.JunkScore <= 0 || s.JunkScore > 1000 {
		errs["junkScore"] = "must be greater than 0"
	}
	if s.RejectScore < 0 || (s.RejectScore > 0 && s.RejectScore <= s.JunkScore) {
		errs["rejectScore"] = "must be 0 (off) or greater than junkScore"
	}
	s.ClamdAddr = strings.TrimSpace(s.ClamdAddr)
	if s.ClamdAddr != "" {
		if _, _, err := net.SplitHostPort(s.ClamdAddr); err != nil {
			errs["clamdAddr"] = "must be host:port"
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return errs
}

// isTrusted reports whether ip is in a trusted network.
func (s *Settings) isTrusted(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	for _, p := range s.trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// loadSettings reads the stored settings over the defaults. A broken stored
// value is logged by the caller and the defaults apply.
func loadSettings(ctx context.Context, st *store.Store, getenv func(string) string) (*Settings, error) {
	s := defaultSettings(getenv)
	v, ok, err := st.GetSetting(ctx, settingsKey)
	if err != nil {
		return s, err
	}
	if ok && v != "" {
		if err := json.Unmarshal([]byte(v), s); err != nil {
			s = defaultSettings(getenv)
			s.normalize()
			return s, fmt.Errorf("inbound: stored settings unreadable: %w", err)
		}
	}
	if errs := s.normalize(); errs != nil {
		s = defaultSettings(getenv)
		s.normalize()
		return s, fmt.Errorf("inbound: stored settings invalid: %v", errs)
	}
	if clamdForcedOff(getenv) {
		s.ClamdAddr = ""
	}
	return s, nil
}

// clamdForcedOff reports UPLANCEMAIL_INBOUND_CLAMD_ADDR=off (or none): this
// host has no virus scanner, whatever the stored settings say. A database
// restored from a host that had clamd would otherwise point at an address
// that does not exist here, and every inbound message would be deferred.
func clamdForcedOff(getenv func(string) string) bool {
	switch strings.ToLower(strings.TrimSpace(getenv(envClamd))) {
	case "off", "none":
		return true
	}
	return false
}

// envClamdAddr is the clamd address from the environment ("" when unset or
// forced off).
func envClamdAddr(getenv func(string) string) string {
	if clamdForcedOff(getenv) {
		return ""
	}
	return strings.TrimSpace(getenv(envClamd))
}
