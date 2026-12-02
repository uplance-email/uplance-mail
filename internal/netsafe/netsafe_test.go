package netsafe

import (
	"net/netip"
	"testing"
)

func TestIsPublic(t *testing.T) {
	for addr, want := range map[string]bool{
		"1.1.1.1":              true,
		"2a00:1450:4001::200e": true,
		"127.0.0.1":            false,
		"10.1.2.3":             false,
		"172.16.0.1":           false,
		"192.168.1.1":          false,
		"169.254.169.254":      false, // cloud metadata
		"100.64.0.1":           false, // CGNAT
		"192.88.99.1":          false, // 6to4 relay anycast
		"0.0.0.0":              false,
		"::1":                  false,
		"::ffff:127.0.0.1":     false, // IPv4-mapped loopback
		"::ffff:1.1.1.1":       true,  // IPv4-mapped public, unmapped first
		"64:ff9b::a00:1":       false, // NAT64 of 10.0.0.1
		"2002:a00:1::1":        false, // 6to4 of 10.0.0.1
		"2001::1":              false, // Teredo
		"3fff::1":              false, // documentation
		"5f00::1":              false, // SRv6
		"fd00::1":              false,
		"fe80::1":              false,
		"ff02::1":              false,
	} {
		if got := IsPublic(netip.MustParseAddr(addr)); got != want {
			t.Errorf("IsPublic(%s) = %v, want %v", addr, got, want)
		}
	}
	if IsPublic(netip.Addr{}) || IsPublic(netip.MustParseAddr("fe80::1%eth0")) {
		t.Error("zero or zoned address accepted")
	}
}
