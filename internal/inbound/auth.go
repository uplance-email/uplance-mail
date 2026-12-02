package inbound

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/mail"
	"strings"
	"time"

	"blitiri.com.ar/go/spf"
	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-msgauth/dmarc"
	"github.com/emersion/go-smtp"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"uplancemail/internal/smtpin"
	"uplancemail/internal/store"
)

// ---------------------------------------------------------------- SPF

type spfKey struct{}

// spfOutcome is the SPF result of the current transaction.
type spfOutcome struct {
	Result string // spf.Result values: pass, fail, softfail, neutral, none, temperror, permerror
	Domain string // the domain checked: MAIL FROM domain, or the HELO name for the null sender
	Helo   bool   // Domain is the HELO name
}

type spfCheck struct{ svc *service }

func (*spfCheck) Name() string { return "spf" }

func (c *spfCheck) CheckMail(ctx context.Context, s *smtpin.Session) smtpin.Decision {
	out := &spfOutcome{Result: string(spf.None)}
	if _, d, err := store.SplitAddress(s.MailFrom); err == nil {
		out.Domain = d
	} else {
		out.Domain, out.Helo = strings.ToLower(strings.TrimSuffix(s.HELO, ".")), true
	}
	s.Set(spfKey{}, out)
	s.Auth.SPF = out.Result
	if c.svc.dns == nil || !s.RemoteIP.IsValid() || c.svc.trusted(s) {
		return smtpin.Continue()
	}
	// The SPF library looks the domain up as written: an IDN sender domain
	// goes in as A-labels (RFC 8616 4), the local part (macros) as sent.
	sender := s.MailFrom
	if a, err := store.ASCIIDomainAddress(sender); err == nil {
		sender = a
	}
	res, err := spf.CheckHostWithSender(net.IP(s.RemoteIP.Unmap().AsSlice()), s.HELO, sender,
		spf.WithContext(ctx), spf.WithResolver(c.svc.dns))
	out.Result = string(res)
	s.Auth.SPF = out.Result
	if err != nil && res != spf.Pass {
		c.svc.log.Debug("spf", "sid", s.ID, "domain", out.Domain, "result", res, "err", err)
	}
	return smtpin.Continue()
}

func spfOf(s *smtpin.Session) *spfOutcome {
	if o, ok := s.Get(spfKey{}).(*spfOutcome); ok {
		return o
	}
	return &spfOutcome{Result: string(spf.None)}
}

// ---------------------------------------------------------------- DKIM

type dkimKey struct{}

// dkimSig is the verification result of one DKIM-Signature.
type dkimSig struct {
	Domain   string
	Selector string
	Result   string // pass, fail, neutral, temperror, permerror
	Reason   string
}

type dkimCheck struct{ svc *service }

func (*dkimCheck) Name() string { return "dkim" }

// authservID extracts the authserv-id of an Authentication-Results value.
func authservID(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, ';'); i >= 0 {
		v = v[:i]
	}
	if f := strings.Fields(v); len(f) > 0 {
		return strings.ToLower(strings.TrimSuffix(f[0], "."))
	}
	return ""
}

func (c *dkimCheck) CheckData(ctx context.Context, m *smtpin.Message) smtpin.Decision {
	// Anything claiming to be our verdict was forged upstream (RFC 8601 5).
	host := c.svc.hostname
	m.RemoveHeader("Authentication-Results", func(v string) bool { return authservID(v) == host })
	for _, k := range []string{"X-Spam-Score", "X-Spam-Status", "X-Spam-Flag", "X-Spam-Reasons", "X-Spam-Bayes", "X-Virus-Scanned", "X-Virus-Status"} {
		m.RemoveHeader(k, nil)
	}
	if c.svc.dns == nil || c.svc.trusted(m.Session) || !m.Header.Has("DKIM-Signature") {
		m.Session.Set(dkimKey{}, []dkimSig{})
		return smtpin.Continue()
	}
	r, err := m.Open()
	if err != nil {
		return smtpin.Continue()
	}
	defer r.Close()
	sigs := verifyDKIM(ctx, c.svc.dns, r, m.Header.Values("DKIM-Signature"))
	m.Session.Set(dkimKey{}, sigs)
	return smtpin.Continue()
}

// verifyDKIM verifies up to 5 signatures of the message in r.
func verifyDKIM(ctx context.Context, res Resolver, r io.Reader, rawSigs []string) []dkimSig {
	vs, err := dkim.VerifyWithOptions(r, &dkim.VerifyOptions{
		LookupTXT: func(name string) ([]string, error) {
			qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			// d= should be A-labels already; a signer that wrote U-labels
			// (RFC 8616 5) still gets its key looked up. Raw punycode: the
			// Lookup profile refuses the "_domainkey" label.
			if a, err := idna.Punycode.ToASCII(strings.ToLower(name)); err == nil {
				name = a
			}
			return res.LookupTXT(qctx, name)
		},
		MaxVerifications: 5,
	})
	sigs := []dkimSig{}
	if err != nil && !errors.Is(err, dkim.ErrTooManySignatures) {
		return append(sigs, dkimSig{Result: "permerror", Reason: "malformed message"})
	}
	selectors := map[string]string{} // d= -> s= from the raw fields, for the A-R header
	for _, raw := range rawSigs {
		d, s := dkimTag(raw, "d"), dkimTag(raw, "s")
		if _, ok := selectors[d]; !ok {
			selectors[d] = s
		}
	}
	for _, v := range vs {
		d := strings.ToLower(v.Domain)
		sig := dkimSig{Domain: d, Selector: selectors[d], Result: "pass"}
		// Credited to the domain whose key was looked up (the raw punycode
		// form above), never to a mapped form: UTS46 would turn
		// "pay­pal.com" (key at xn--paypal-dja.com) into paypal.com and
		// align it with a From it does not own.
		if a, err := idna.Punycode.ToASCII(d); err == nil {
			sig.Domain = a
		}
		if a, err := store.NormalizeDomain(sig.Domain); err == nil && a == sig.Domain {
			sig.Domain = a // already the A-label form the From domain has
		} else {
			sig.Domain = strings.TrimSuffix(sig.Domain, ".")
		}
		switch {
		case v.Err == nil:
		case dkim.IsTempFail(v.Err):
			sig.Result, sig.Reason = "temperror", v.Err.Error()
		case dkim.IsPermFail(v.Err):
			sig.Result, sig.Reason = "permerror", v.Err.Error()
		default:
			sig.Result, sig.Reason = "fail", v.Err.Error()
		}
		sigs = append(sigs, sig)
	}
	return sigs
}

// dkimTag returns tag t of a raw DKIM-Signature value, lowercased.
func dkimTag(raw, t string) string {
	for _, part := range strings.Split(raw, ";") {
		k, v, ok := strings.Cut(part, "=")
		if ok && strings.TrimSpace(k) == t {
			return strings.ToLower(strings.Join(strings.Fields(v), ""))
		}
	}
	return ""
}

func dkimOf(s *smtpin.Session) []dkimSig {
	l, _ := s.Get(dkimKey{}).([]dkimSig)
	return l
}

// ---------------------------------------------------------------- DMARC

type dmarcKey struct{}

// dmarcOutcome is the DMARC evaluation of a message.
type dmarcOutcome struct {
	Result      string // pass, fail, none, temperror, permerror
	FromDomain  string
	Policy      string // effective policy: none, quarantine, reject ("" without record)
	Applied     string // what we did: "", "junk", "reject"
	SPFAligned  bool
	DKIMAligned bool
}

type dmarcCheck struct{ svc *service }

func (*dmarcCheck) Name() string { return "dmarc" }

func (c *dmarcCheck) CheckData(ctx context.Context, m *smtpin.Message) smtpin.Decision {
	sp, sigs := spfOf(m.Session), dkimOf(m.Session)
	out := &dmarcOutcome{Result: "none"}
	m.Session.Set(dmarcKey{}, out)
	defer func() { m.Session.Auth.DMARC = out.Result }()
	trusted := c.svc.trusted(m.Session)
	domains, ferr := fromDomains(m.Header.Values("From"))
	if ferr != nil && !trusted {
		// Several or no authors cannot be evaluated (RFC 7489 6.6.1), and
		// clients show the first one: refuse rather than deliver unchecked.
		out.Result = "fail"
		return c.svc.reject(550, smtp.EnhancedCode{5, 7, 1}, "Message rejected: "+ferr.Error())
	}
	if len(domains) > 0 {
		out.FromDomain = domains[0]
	}
	if !trusted && c.svc.dns != nil {
		local := func(d string) bool { return c.svc.isLocalDomain(ctx, d) }
		*out = *evaluateFrom(ctx, c.svc.dns, domains, sp, sigs, local)
	}
	skipped := trusted || c.svc.dns == nil
	if trusted {
		m.AddHeader("Authentication-Results", formatAuthResults(c.svc.hostname, sp, sigs, out, skipped))
		return smtpin.Continue()
	}

	// SPF + DKIM passing for the sender domain: exempt it from greylisting.
	if set := c.svc.settings(); set.Greylist && sp.Result == string(spf.Pass) && !sp.Helo && dkimPassFor(sigs, sp.Domain) {
		if err := whitelistDomain(ctx, c.svc.st, orgDomain(sp.Domain), c.svc.now(), set); err != nil {
			c.svc.log.Warn("greylist whitelist", "err", err)
		}
	}

	d := smtpin.Continue()
	if out.Result == "fail" {
		switch out.Policy {
		case string(dmarc.PolicyReject):
			if c.svc.settings().DMARCReject == DMARCActionReject {
				out.Applied = "reject"
				d = c.svc.reject(550, smtp.EnhancedCode{5, 7, 1},
					fmt.Sprintf("Message rejected: DMARC policy of %s requires it (unauthenticated sender)", out.FromDomain))
				break
			}
			out.Applied = "junk"
			m.MarkSpam(5, "dmarc=fail,p=reject")
		case dmarc.PolicyQuarantine:
			out.Applied = "junk"
			m.MarkSpam(4, "dmarc=fail,p=quarantine")
		default:
			m.AddScore(2, "dmarc=fail,p=none")
		}
	}
	m.AddHeader("Authentication-Results", formatAuthResults(c.svc.hostname, sp, sigs, out, skipped))
	return d
}

// fromDomains returns the distinct domains of the From addresses, in order.
// It fails unless there is exactly one From field with at least one valid
// address.
func fromDomains(values []string) ([]string, error) {
	if len(values) != 1 {
		return nil, errors.New("exactly one From header field is required")
	}
	addrs, err := (&mail.AddressParser{WordDecoder: wordDecoder}).ParseList(values[0])
	if err != nil || len(addrs) == 0 {
		return nil, errors.New("the From header field has no valid address")
	}
	var out []string
	seen := map[string]bool{}
	for _, a := range addrs {
		_, d, err := store.SplitAddress(a.Address)
		if err != nil {
			return nil, errors.New("the From header field has an invalid address")
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out, nil
}

// authenticatedFor reports an aligned (relaxed) SPF or DKIM pass for d.
func authenticatedFor(d string, sp *spfOutcome, sigs []dkimSig) bool {
	return (sp.Result == string(spf.Pass) && !sp.Helo && orgDomain(sp.Domain) == orgDomain(d)) || dkimPassFor(sigs, d)
}

// evaluateFrom evaluates DMARC for every author domain. An author on one of
// our own domains without an aligned SPF/DKIM pass is a DMARC fail (at least
// quarantine) whatever the published record says: our users never send
// over port 25. Otherwise the worst result wins: any fail (strongest policy
// first), then temperror/permerror/none; pass only if every domain passes.
func evaluateFrom(ctx context.Context, r Resolver, domains []string, sp *spfOutcome, sigs []dkimSig, local func(string) bool) *dmarcOutcome {
	for _, d := range domains {
		if !local(d) || authenticatedFor(d, sp, sigs) {
			continue
		}
		out := &dmarcOutcome{FromDomain: d}
		evaluateDMARC(ctx, r, out, sp, sigs)
		out.Result = "fail"
		if out.Policy != string(dmarc.PolicyReject) && out.Policy != string(dmarc.PolicyQuarantine) {
			out.Policy = string(dmarc.PolicyQuarantine)
		}
		return out
	}
	rank := map[string]int{"none": 1, "permerror": 2, "temperror": 3}
	policyRank := map[string]int{string(dmarc.PolicyQuarantine): 1, string(dmarc.PolicyReject): 2}
	var worst *dmarcOutcome
	for _, d := range domains {
		out := &dmarcOutcome{Result: "none", FromDomain: d}
		evaluateDMARC(ctx, r, out, sp, sigs)
		switch {
		case worst == nil:
			worst = out
		case out.Result == "fail":
			if worst.Result != "fail" || policyRank[out.Policy] > policyRank[worst.Policy] {
				worst = out
			}
		case worst.Result == "fail":
		case worst.Result == "pass" && out.Result != "pass", rank[out.Result] > rank[worst.Result]:
			worst = out
		}
	}
	if worst == nil {
		return &dmarcOutcome{Result: "none"}
	}
	return worst
}

// orgDomain is the organizational domain (public suffix + 1).
func orgDomain(d string) string {
	d = strings.TrimSuffix(strings.ToLower(d), ".")
	if o, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
		return o
	}
	return d
}

func aligned(a, b string, mode dmarc.AlignmentMode) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	if a == "" || b == "" {
		return false
	}
	if mode == dmarc.AlignmentStrict {
		return a == b
	}
	return orgDomain(a) == orgDomain(b)
}

func dkimPassFor(sigs []dkimSig, domain string) bool {
	for _, s := range sigs {
		if s.Result == "pass" && aligned(s.Domain, domain, dmarc.AlignmentRelaxed) {
			return true
		}
	}
	return false
}

// lookupDMARC finds the policy record for from: the domain's own, else its
// organizational domain's (subdomain policy then applies).
func lookupDMARC(ctx context.Context, r Resolver, from string) (rec *dmarc.Record, sub bool, err error) {
	lookup := func(d string) (*dmarc.Record, error) {
		return dmarc.LookupWithOptions(d, &dmarc.LookupOptions{LookupTXT: func(name string) ([]string, error) {
			qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			txt, err := r.LookupTXT(qctx, name)
			if err != nil && isNotFound(err) {
				return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
			}
			return txt, err
		}})
	}
	rec, err = lookup(from)
	if errors.Is(err, dmarc.ErrNoPolicy) {
		if org := orgDomain(from); org != from {
			rec, err = lookup(org)
			sub = true
		}
	}
	return rec, sub, err
}

func evaluateDMARC(ctx context.Context, r Resolver, out *dmarcOutcome, sp *spfOutcome, sigs []dkimSig) {
	rec, sub, err := lookupDMARC(ctx, r, out.FromDomain)
	switch {
	case errors.Is(err, dmarc.ErrNoPolicy):
		out.Result = "none"
		return
	case err != nil && (dmarc.IsTempFail(err) || isTemporary(err)):
		out.Result = "temperror"
		return
	case err != nil:
		out.Result = "permerror"
		return
	}
	out.SPFAligned = sp.Result == string(spf.Pass) && !sp.Helo && aligned(sp.Domain, out.FromDomain, rec.SPFAlignment)
	for _, s := range sigs {
		if s.Result == "pass" && aligned(s.Domain, out.FromDomain, rec.DKIMAlignment) {
			out.DKIMAligned = true
		}
	}
	policy := rec.Policy
	if sub && rec.SubdomainPolicy != "" {
		policy = rec.SubdomainPolicy
	}
	out.Policy = string(policy)
	if out.SPFAligned || out.DKIMAligned {
		out.Result = "pass"
		return
	}
	out.Result = "fail"
	// pct: the policy applies to that share of failing mail; the rest gets
	// the next weaker policy (RFC 7489 6.6.4).
	if rec.Percent != nil && *rec.Percent < 100 && rand.IntN(100) >= *rec.Percent {
		switch policy {
		case dmarc.PolicyReject:
			out.Policy = dmarc.PolicyQuarantine
		case dmarc.PolicyQuarantine:
			out.Policy = string(dmarc.PolicyNone)
		}
	}
}

func dmarcOf(s *smtpin.Session) *dmarcOutcome {
	if o, ok := s.Get(dmarcKey{}).(*dmarcOutcome); ok {
		return o
	}
	return &dmarcOutcome{Result: "none"}
}

// formatAuthResults renders our Authentication-Results field (RFC 8601),
// one method per folded line.
func formatAuthResults(host string, sp *spfOutcome, sigs []dkimSig, dm *dmarcOutcome, skipped bool) string {
	if skipped {
		return host + "; none"
	}
	var b strings.Builder
	b.WriteString(host)
	prop := "smtp.mailfrom"
	if sp.Helo {
		prop = "smtp.helo"
	}
	fmt.Fprintf(&b, ";\n spf=%s %s=%s", sp.Result, prop, token(sp.Domain))
	if len(sigs) == 0 {
		b.WriteString(";\n dkim=none")
	}
	for _, s := range sigs {
		fmt.Fprintf(&b, ";\n dkim=%s", s.Result)
		if s.Reason != "" && s.Result != "pass" {
			fmt.Fprintf(&b, " (%s)", comment(s.Reason))
		}
		if s.Domain != "" {
			fmt.Fprintf(&b, " header.d=%s", token(s.Domain))
		}
		if s.Selector != "" {
			fmt.Fprintf(&b, " header.s=%s", token(s.Selector))
		}
	}
	fmt.Fprintf(&b, ";\n dmarc=%s", dm.Result)
	if dm.Policy != "" {
		fmt.Fprintf(&b, " (p=%s", dm.Policy)
		if dm.Applied != "" {
			fmt.Fprintf(&b, " dis=%s", dm.Applied)
		}
		b.WriteString(")")
	}
	if dm.FromDomain != "" {
		fmt.Fprintf(&b, " header.from=%s", token(dm.FromDomain))
	}
	return b.String()
}

// token keeps a value safe for an A-R property (domain-ish characters).
func token(s string) string {
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-_@+", r) {
			return r
		}
		return -1
	}, s)
	if s == "" {
		return "unknown"
	}
	if len(s) > 255 {
		s = s[:255]
	}
	return s
}

func comment(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r >= 0x7f || r == '(' || r == ')' || r == '\\' {
			return -1
		}
		return r
	}, s)
	if len(s) > 100 {
		s = s[:100]
	}
	return s
}
