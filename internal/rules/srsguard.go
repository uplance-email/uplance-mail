package rules

import (
	"context"
	"strings"
	"time"

	"github.com/emersion/go-smtp"

	"uplancemail/internal/auth"
	"uplancemail/internal/logip"
	"uplancemail/internal/rules/srs"
	"uplancemail/internal/smtpin"
	"uplancemail/internal/store"
)

// SRS bounce addresses relay to the original sender, so they would be an
// open relay to that sender for the address lifetime. Only bounces may use
// them, one recipient per transaction, and only a few per hour.
var (
	srsAddrLimit = auth.Limit{Max: 5, Window: time.Hour}  // per SRS address
	srsIPLimit   = auth.Limit{Max: 30, Window: time.Hour} // per client IP (/64 for IPv6)
)

// srsGuard is the inbound RcptChecker for SRS recipients.
type srsGuard struct{ e *engine }

func (*srsGuard) Name() string { return "srs-guard" }

func isSRSAddress(addr string) bool {
	local, _, err := store.SplitAddress(addr)
	return err == nil && srs.IsSRS(local)
}

func srsReject(msg string) smtpin.Decision {
	return smtpin.Reject(550, smtp.EnhancedCode{5, 7, 1}, msg)
}

func (g *srsGuard) CheckRcpt(ctx context.Context, s *smtpin.Session, rcpt smtpin.Recipient) smtpin.Decision {
	if !isSRSAddress(rcpt.Address) {
		for _, r := range s.Rcpts {
			if isSRSAddress(r.Address) {
				return srsReject("A bounce address must be the only recipient")
			}
		}
		return smtpin.Continue()
	}
	if s.MailFrom != "" {
		return srsReject("This address accepts only delivery status notifications")
	}
	if len(s.Rcpts) > 0 {
		return srsReject("A bounce address must be the only recipient")
	}
	// The per-address bucket names one of our own SRS addresses and is
	// persistent; the per-client one names the connecting server's address
	// and therefore lives in memory only (auth.Service.Allow/Hit): no IP
	// address is written to disk.
	addrBucket := "rules:srs:" + strings.ToLower(rcpt.Address)
	ipBucket := "rules:srsip:" + auth.ClientKey(s.RemoteIP.String())
	n, err := g.e.st.CountRateEvents(ctx, addrBucket, g.e.now().Add(-srsAddrLimit.Window))
	if err != nil {
		g.e.log.Warn("srs rate limit", "err", err)
		return smtpin.TempFail(451, smtp.EnhancedCode{4, 3, 0}, "Temporary failure, try again later")
	}
	ipOK, _ := g.e.auth.Allow(ctx, ipBucket, srsIPLimit)
	if n >= srsAddrLimit.Max || !ipOK {
		g.e.log.Info("SRS address rate limited", "rcpt", rcpt.Address, logip.Attr("ip", s.RemoteIP.String()))
		return srsReject("Too many bounces to this address")
	}
	if err := g.e.st.RecordRateEvent(ctx, addrBucket); err != nil {
		g.e.log.Warn("srs rate limit", "err", err)
	}
	_ = g.e.auth.Hit(ctx, ipBucket)
	return smtpin.Continue()
}
