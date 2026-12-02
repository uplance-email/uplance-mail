package diagnostics

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
)

// isSPF reports whether a TXT value is an SPF record ("v=spf1" + space or end).
func isSPF(t string) bool {
	l := strings.ToLower(strings.TrimSpace(t))
	return l == "v=spf1" || strings.HasPrefix(l, "v=spf1 ")
}

func spfRecords(txt []string) []string {
	out := []string{}
	for _, t := range txt {
		if isSPF(t) {
			out = append(out, strings.TrimSpace(t))
		}
	}
	return out
}

// spfTerm is one directive or modifier of an SPF record.
type spfTerm struct {
	Qual  byte   // '+', '-', '~', '?' (mechanisms only)
	Name  string // lowercased mechanism or modifier name
	Value string // domain-spec / ip / cidr, "" if none
	Mod   bool   // name=value modifier
}

var spfMechs = map[string]bool{"all": true, "include": true, "a": true, "mx": true, "ptr": true, "ip4": true, "ip6": true, "exists": true}

// parseSPF splits a record into terms and reports syntax problems.
func parseSPF(rec string) (terms []spfTerm, problems []string) {
	f := strings.Fields(rec)
	if len(f) == 0 || !strings.EqualFold(f[0], "v=spf1") {
		return nil, []string{"the record does not start with v=spf1"}
	}
	seenMod := map[string]bool{}
	for _, raw := range f[1:] {
		t := spfTerm{Qual: '+'}
		s := raw
		if i := strings.IndexAny(s, ":/="); i >= 0 && s[i] == '=' {
			t.Mod, t.Name, t.Value = true, strings.ToLower(s[:i]), s[i+1:]
			if t.Name == "redirect" || t.Name == "exp" {
				if seenMod[t.Name] {
					problems = append(problems, fmt.Sprintf("%q appears more than once", t.Name))
				}
				seenMod[t.Name] = true
				if t.Value == "" {
					problems = append(problems, fmt.Sprintf("%q needs a domain", raw))
				}
			}
			terms = append(terms, t)
			continue
		}
		if strings.ContainsRune("+-~?", rune(s[0])) {
			t.Qual, s = s[0], s[1:]
		}
		name, val := s, ""
		if i := strings.IndexAny(s, ":/"); i >= 0 {
			name, val = s[:i], s[i:]
			val = strings.TrimPrefix(val, ":")
		}
		t.Name, t.Value = strings.ToLower(name), val
		if !spfMechs[t.Name] {
			problems = append(problems, fmt.Sprintf("unknown mechanism %q", raw))
			continue
		}
		switch t.Name {
		case "all":
			if val != "" {
				problems = append(problems, fmt.Sprintf("%q takes no argument", raw))
			}
		case "include", "exists":
			if val == "" {
				problems = append(problems, fmt.Sprintf("%q needs a domain", raw))
			}
		case "ip4":
			if !validCIDR(val, true) {
				problems = append(problems, fmt.Sprintf("%q is not a valid IPv4 address or network", raw))
			}
		case "ip6":
			if !validCIDR(val, false) {
				problems = append(problems, fmt.Sprintf("%q is not a valid IPv6 address or network", raw))
			}
		}
		terms = append(terms, t)
	}
	return terms, problems
}

func validCIDR(v string, v4 bool) bool {
	if v == "" {
		return false
	}
	var ip netip.Addr
	var err error
	if strings.Contains(v, "/") {
		var p netip.Prefix
		p, err = netip.ParsePrefix(v)
		ip = p.Addr()
	} else {
		ip, err = netip.ParseAddr(v)
	}
	return err == nil && ip.Is4() == v4
}

// allTerm returns the "all" mechanism of terms, if any.
func allTerm(terms []spfTerm) (spfTerm, bool) {
	for _, t := range terms {
		if !t.Mod && t.Name == "all" {
			return t, true
		}
	}
	return spfTerm{}, false
}

// countLookups counts the DNS-querying terms of domain's SPF record,
// following include and redirect (RFC 7208 4.6.4 limit: 10).
func countLookups(ctx context.Context, d dnsx, terms []spfTerm, depth int, seen map[string]bool) (int, []string, error) {
	n := 0
	var trail []string
	_, hasAll := allTerm(terms)
	for _, t := range terms {
		var follow string
		switch {
		case !t.Mod && (t.Name == "a" || t.Name == "mx" || t.Name == "ptr" || t.Name == "exists"):
			n++
		case !t.Mod && t.Name == "include":
			n++
			follow = t.Value
		case t.Mod && t.Name == "redirect" && !hasAll:
			n++
			follow = t.Value
		}
		if follow == "" || strings.Contains(follow, "%") || depth > 10 || n > 10 {
			continue
		}
		key := trimDot(follow)
		if seen[key] {
			continue
		}
		seen[key] = true
		txt, err := d.TXT(ctx, key)
		if err != nil {
			return n, trail, fmt.Errorf("%s: %w", key, err)
		}
		recs := spfRecords(txt)
		if len(recs) != 1 {
			trail = append(trail, fmt.Sprintf("%s has %d SPF records", key, len(recs)))
			continue
		}
		sub, _ := parseSPF(recs[0])
		m, tr, err := countLookups(ctx, d, sub, depth+1, seen)
		trail = append(trail, fmt.Sprintf("%s: %d lookups", key, m))
		trail = append(trail, tr...)
		n += m
		if err != nil {
			return n, trail, err
		}
	}
	return n, trail, nil
}

// mergeSPF adds mech to an SPF record in front of its "all"/redirect, or
// builds a fresh record.
func mergeSPF(rec, mech string) string {
	if rec == "" {
		return "v=spf1 " + mech + " -all"
	}
	f := strings.Fields(rec)
	for i, t := range f {
		l := strings.ToLower(strings.TrimLeft(t, "+-~?"))
		if l == "all" || strings.HasPrefix(l, "redirect=") {
			return strings.Join(append(append(append([]string{}, f[:i]...), mech), f[i:]...), " ")
		}
	}
	return strings.Join(append(f, mech), " ") + " -all"
}
