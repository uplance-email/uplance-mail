package dmarcreports

import (
	"strings"

	"github.com/emersion/go-msgauth/authres"
	"golang.org/x/net/publicsuffix"
)

// Who may report. Anybody can mail a report mailbox, and the reports name
// themselves (org_name, report_id), so a report mail counts only when it
// is authenticated: our inbound MX writes its verdict into the topmost
// Authentication-Results field with our authserv-id (forged ones are
// stripped there; local deliveries of users' mail carry "none" on top, see
// outbound deliverLocal). The rules:
//
//   - a verdict of ours with dmarc=pass: the reports are stored for the
//     organizational domain of the authenticated From (the "sender"), and
//     their dedupe key is scoped by it;
//   - a verdict of ours without dmarc=pass: the reports are refused;
//   - no verdict of ours (the mailbox's owner put the mail there by IMAP
//     or an import, or the inbound checks are off): stored unscoped, as
//     before.
//
// The sender is not required to match the report's own org_name or
// contact address: large reporters mail from other domains than they name
// (Yahoo: dmarc.yahoo.com and yahooinc.com).

// mailAuth is what our verdict says about a report mail.
type mailAuth struct {
	checked bool   // a verdict of ours is present
	sender  string // the organizational domain that passed DMARC; "" = none
}

// reportAuth reads the topmost Authentication-Results field of host from
// fields (top to bottom).
func reportAuth(fields []string, host string) mailAuth {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, v := range fields {
		id, results, err := authres.Parse(v)
		if !strings.EqualFold(strings.TrimSuffix(id, "."), host) {
			continue
		}
		out := mailAuth{checked: true}
		if err != nil {
			return out
		}
		for _, r := range results {
			if d, ok := r.(*authres.DMARCResult); ok && d.Value == authres.ResultPass {
				out.sender = orgDomain(d.From)
			}
		}
		return out
	}
	return mailAuth{}
}

// orgDomain is the registrable domain of d ("" if d is no domain).
func orgDomain(d string) string {
	d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
	if !strings.Contains(d, ".") || len(d) > 253 {
		return ""
	}
	for _, r := range d {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return "" // A-labels only (our verdict writes them)
		}
	}
	if o, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
		return o
	}
	return d
}

// scopedReportID is the stored report id: the reporter's own, prefixed
// with the authenticated sender (if any).
func scopedReportID(sender, id string) string {
	if sender == "" {
		return id
	}
	return sender + ":" + id
}

// shownReportID undoes scopedReportID.
func shownReportID(sender, stored string) string {
	if sender != "" && strings.HasPrefix(stored, sender+":") {
		return stored[len(sender)+1:]
	}
	return stored
}
