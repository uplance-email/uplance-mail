package inbound

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-smtp"
	"golang.org/x/time/rate"

	"uplancemail/internal/smtpin"
)

// ---------------------------------------------------------------- shared helpers

// score is one contribution to the spam score, recorded by envelope-stage
// checks (which have no Message yet) and applied by the spam check.
type score struct {
	Points float64
	Reason string
}

type connScoresKey struct{}

// addConnScore records a score for the rest of the connection.
func addConnScore(s *smtpin.Session, points float64, reason string) {
	l, _ := s.Get(connScoresKey{}).([]score)
	s.SetConn(connScoresKey{}, append(append([]score(nil), l...), score{points, reason}))
}

func (s *service) reject(code int, enh smtp.EnhancedCode, msg string) smtpin.Decision {
	s.stats.inc(statRejected)
	return smtpin.Reject(code, enh, msg)
}

func (s *service) tempFail(code int, enh smtp.EnhancedCode, msg string) smtpin.Decision {
	s.stats.inc(statDeferred)
	return smtpin.TempFail(code, enh, msg)
}

// ---------------------------------------------------------------- connection limits

// connLimiter tracks concurrent sessions and the connection rate per client.
type connLimiter struct {
	mu       sync.Mutex
	active   map[netip.Prefix]int
	sessions map[string]netip.Prefix // counted session id -> client
	rates    map[netip.Prefix]*rate.Limiter
}

func newConnLimiter() *connLimiter {
	return &connLimiter{active: map[netip.Prefix]int{}, sessions: map[string]netip.Prefix{}, rates: map[netip.Prefix]*rate.Limiter{}}
}

// open counts a new session; it returns "" or why the session is refused.
// countRate is false for the EHLO after STARTTLS (same TCP connection).
func (l *connLimiter) open(id string, ip netip.Addr, maxConc, perMinute int, countRate bool, now time.Time) string {
	k := ipKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.sessions[id]; ok {
		return ""
	}
	if perMinute > 0 && countRate {
		lim := l.rates[k]
		if lim == nil || lim.Burst() != perMinute {
			lim = rate.NewLimiter(rate.Every(time.Minute/time.Duration(perMinute)), perMinute)
			l.rates[k] = lim
		}
		if !lim.AllowN(now, 1) {
			return "rate"
		}
	}
	if maxConc > 0 && l.active[k] >= maxConc {
		return "concurrency"
	}
	l.active[k]++
	l.sessions[id] = k
	return ""
}

func (l *connLimiter) close(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	k, ok := l.sessions[id]
	if !ok {
		return
	}
	delete(l.sessions, id)
	if l.active[k]--; l.active[k] <= 0 {
		delete(l.active, k)
	}
}

// sweep drops rate limiters of clients that are idle and fully replenished.
func (l *connLimiter) sweep() {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, lim := range l.rates {
		if l.active[k] == 0 && lim.TokensAt(now) >= float64(lim.Burst()) {
			delete(l.rates, k)
		}
	}
}

func (l *connLimiter) activeFor(ip netip.Addr) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.active[ipKey(ip)]
}

// limitsCheck enforces per-client concurrency and connection rate at
// connect time and the configured message size at DATA.
type limitsCheck struct{ svc *service }

func (*limitsCheck) Name() string { return "limits" }

func (c *limitsCheck) CheckConnect(_ context.Context, s *smtpin.Session) smtpin.Decision {
	set := c.svc.settings()
	if !s.RemoteIP.IsValid() || set.isTrusted(s.RemoteIP) {
		return smtpin.Continue()
	}
	switch c.svc.conns.open(s.ID, s.RemoteIP, set.MaxConnectionsPerIP, set.ConnectionsPerMinute, s.TLS == nil, c.svc.now()) {
	case "rate":
		return c.svc.tempFail(421, smtp.EnhancedCode{4, 7, 0}, "Too many connections from your IP, slow down")
	case "concurrency":
		return c.svc.tempFail(421, smtp.EnhancedCode{4, 7, 0}, "Too many concurrent connections from your IP")
	}
	return smtpin.Continue()
}

func (c *limitsCheck) SessionClosed(s *smtpin.Session) { c.svc.conns.close(s.ID) }

func (c *limitsCheck) CheckData(_ context.Context, m *smtpin.Message) smtpin.Decision {
	if max := c.svc.settings().MaxMessageBytes; max > 0 && m.Size > max {
		return c.svc.reject(552, smtp.EnhancedCode{5, 3, 4}, fmt.Sprintf("Message too large (limit %d bytes)", max))
	}
	return smtpin.Continue()
}

// ---------------------------------------------------------------- HELO

// heloCheck refuses clients that claim to be us and scores implausible
// greetings and missing reverse DNS.
type heloCheck struct{ svc *service }

func (*heloCheck) Name() string { return "helo" }

func (c *heloCheck) CheckConnect(ctx context.Context, s *smtpin.Session) smtpin.Decision {
	set := c.svc.settings()
	if set.isTrusted(s.RemoteIP) {
		return smtpin.Continue()
	}
	v := heloVerdict(s.HELO, s.RemoteIP, func(d string) bool { return c.svc.isLocalDomain(ctx, d) })
	if v.forged && set.RejectForgedHELO {
		return c.svc.reject(550, smtp.EnhancedCode{5, 7, 1}, "HELO/EHLO names this server; you are not it")
	}
	for _, sc := range v.scores {
		addConnScore(s, sc.Points, sc.Reason)
	}
	if c.svc.dns != nil && s.RemoteIP.IsValid() && s.RemoteIP.IsGlobalUnicast() && !s.RemoteIP.IsPrivate() {
		names, err := c.svc.dns.LookupAddr(ctx, s.RemoteIP.String())
		if (err == nil && len(names) == 0) || isNotFound(err) {
			addConnScore(s, 1.0, "rdns=none")
		}
	}
	return smtpin.Continue()
}

type heloResult struct {
	forged bool
	scores []score
}

// heloVerdict judges a HELO/EHLO argument. local reports whether a domain
// name is ours.
func heloVerdict(helo string, ip netip.Addr, local func(string) bool) heloResult {
	var r heloResult
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(helo)), ".")
	switch {
	case h == "":
		r.scores = append(r.scores, score{2, "helo=empty"})
	case strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]"):
		lit := strings.TrimPrefix(strings.Trim(h, "[]"), "ipv6:")
		a, err := netip.ParseAddr(lit)
		if err != nil {
			r.scores = append(r.scores, score{1.5, "helo=bad-literal"})
		} else if ip.IsValid() && a.Unmap() != ip.Unmap() {
			r.scores = append(r.scores, score{1.5, "helo=literal-mismatch"})
		}
	case isIPString(h):
		r.scores = append(r.scores, score{1.0, "helo=bare-ip"})
	case local(h):
		r.forged = true
		r.scores = append(r.scores, score{5, "helo=forged"})
	case !strings.Contains(h, "."):
		r.scores = append(r.scores, score{1.0, "helo=not-fqdn"})
	}
	return r
}

func isIPString(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}
