package inbound

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-smtp"

	"uplancemail/internal/smtpin"
)

type dnsblKey struct{}

// dnsblHit is one list that lists the client.
type dnsblHit struct {
	Zone   string
	Weight float64
	Reject bool
	Answer string
}

// dnsblCheck looks the client up in every configured list in parallel. Hits
// are scored by the spam check; a list marked Reject refuses the connection.
type dnsblCheck struct{ svc *service }

func (*dnsblCheck) Name() string { return "dnsbl" }

func (c *dnsblCheck) CheckConnect(ctx context.Context, s *smtpin.Session) smtpin.Decision {
	set := c.svc.settings()
	if c.svc.dns == nil || len(set.DNSBL) == 0 || set.isTrusted(s.RemoteIP) || !publicIP(s.RemoteIP) {
		return smtpin.Continue()
	}
	if _, done := s.Get(dnsblKey{}).([]dnsblHit); done { // EHLO again after STARTTLS
		return smtpin.Continue()
	}
	hits := lookupDNSBL(ctx, c.svc.dns, s.RemoteIP, set.DNSBL, func(zone, answer string) {
		c.svc.log.Warn("DNSBL refused the query (public resolver? set "+envDNSServer+")", "zone", zone, "answer", answer)
	})
	s.SetConn(dnsblKey{}, hits)
	for _, h := range hits {
		if h.Reject {
			return c.svc.reject(554, smtp.EnhancedCode{5, 7, 1},
				fmt.Sprintf("Service unavailable; your address is listed on %s", h.Zone)) // no address: the reply is logged
		}
	}
	return smtpin.Continue()
}

func publicIP(ip netip.Addr) bool {
	return ip.IsValid() && ip.IsGlobalUnicast() && !ip.IsPrivate()
}

// dnsblQuery returns the name to look up for ip in zone (RFC 5782).
func dnsblQuery(ip netip.Addr, zone string) string {
	ip = ip.Unmap()
	var b strings.Builder
	if ip.Is4() {
		a := ip.As4()
		fmt.Fprintf(&b, "%d.%d.%d.%d.", a[3], a[2], a[1], a[0])
	} else {
		a := ip.As16()
		const hex = "0123456789abcdef"
		for i := 15; i >= 0; i-- {
			b.WriteByte(hex[a[i]&0xf])
			b.WriteByte('.')
			b.WriteByte(hex[a[i]>>4])
			b.WriteByte('.')
		}
	}
	b.WriteString(zone)
	b.WriteByte('.')
	return b.String()
}

// lookupDNSBL queries all lists concurrently, each with a 5 s deadline.
// Answers outside 127.0.0.0/8 and the 127.255.255.0/24 error codes
// (Spamhaus: query refused/rate limited/typo) are not listings.
func lookupDNSBL(ctx context.Context, r Resolver, ip netip.Addr, lists []DNSBL, refused func(zone, answer string)) []dnsblHit {
	var mu sync.Mutex
	var wg sync.WaitGroup
	hits := []dnsblHit{}
	for _, l := range lists {
		wg.Add(1)
		go func(l DNSBL) {
			defer wg.Done()
			qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			addrs, err := r.LookupHost(qctx, dnsblQuery(ip, l.Zone))
			if err != nil {
				return // NXDOMAIN = not listed; errors are ignored (fail open)
			}
			for _, a := range addrs {
				ans, err := netip.ParseAddr(a)
				if err != nil || !ans.Is4() || ans.As4()[0] != 127 {
					continue
				}
				if v := ans.As4(); v[1] == 255 && v[2] == 255 {
					if refused != nil {
						refused(l.Zone, a)
					}
					return
				}
				mu.Lock()
				hits = append(hits, dnsblHit{Zone: l.Zone, Weight: l.Weight, Reject: l.Reject, Answer: a})
				mu.Unlock()
				return
			}
		}(l)
	}
	wg.Wait()
	sort.Slice(hits, func(i, j int) bool { return hits[i].Zone < hits[j].Zone })
	return hits
}
