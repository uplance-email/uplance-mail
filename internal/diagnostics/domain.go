package diagnostics

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"blitiri.com.ar/go/spf"

	"uplancemail/internal/dkimkeys"
	"uplancemail/internal/domains/mailsec"
	"uplancemail/internal/outbound/sendpool"
	"uplancemail/internal/store"
)

// Domain check groups.
const (
	groupMX     = "mx"
	groupSPF    = "spf"
	groupDKIM   = "dkim"
	groupDMARC  = "dmarc"
	groupTLS    = "transport"
	groupPTR    = "ptr"
	groupCAA    = "caa"
	groupDNSSEC = "dnssec"
)

// quoteTXT renders a TXT value as zone-file strings (split at 255 bytes).
func quoteTXT(v string) string {
	var parts []string
	for len(v) > 255 {
		parts = append(parts, strconv.Quote(v[:255]))
		v = v[255:]
	}
	parts = append(parts, strconv.Quote(v))
	return strings.Join(parts, " ")
}

func txtRR(host, value string) string { return host + ". IN TXT " + quoteTXT(value) }

// tags parses "k=v; k=v" (DMARC, DKIM, TLS-RPT, MTA-STS TXT).
func tags(rec string) map[string]string {
	out := map[string]string{}
	for _, p := range strings.Split(rec, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if ok {
			out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return out
}

func withPrefix(txt []string, prefix string) []string {
	out := []string{}
	for _, t := range txt {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), strings.ToLower(prefix)) {
			out = append(out, strings.TrimSpace(t))
		}
	}
	return out
}

// domainRun carries the state shared by one domain's checks.
type domainRun struct {
	s      *service
	d      dnsx
	name   string
	dom    *store.Domain // nil when the domain is not on this server
	ourIPs []netip.Addr
	mxs    []mxRec
	mxErr  error
}

// CheckDomain runs every DNS check for name. dom is the server's row for
// the domain (nil for a foreign domain: DKIM is then skipped).
func (s *service) CheckDomain(ctx context.Context, name string, dom *store.Domain) *Report {
	start := s.net.Now()
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	r := &domainRun{s: s, d: dnsx{s.net.DNS}, name: trimDot(name), dom: dom}
	r.ourIPs, _ = s.publicIPs(ctx)
	r.mxs, r.mxErr = r.d.MX(ctx, r.name)

	fns := []func(context.Context) []Check{r.checkMX, r.checkSPF, r.checkDKIM, r.checkDMARC, r.checkMTASTS, r.checkTLSRPT, r.checkPTR, r.checkCAA, r.checkDNSSEC, r.checkWKD}
	results := make([][]Check, len(fns))
	var wg sync.WaitGroup
	for i, f := range fns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = f(ctx)
		}()
	}
	wg.Wait()
	rep := &Report{Subject: r.name, CheckedAt: start.UTC(), Checks: []Check{}}
	for _, cs := range results {
		rep.Checks = append(rep.Checks, cs...)
	}
	rep.Status = worst(rep.Checks)
	rep.DurationMs = s.net.Now().Sub(start).Milliseconds()
	return rep
}

func (r *domainRun) isOurHost(ctx context.Context, host string) bool {
	host = trimDot(host)
	if host == r.s.mxHost || host == trimDot(r.s.cfg.Hostname) {
		return true
	}
	ips, _ := r.d.IPs(ctx, host)
	for _, ip := range ips {
		if slices.Contains(r.ourIPs, ip) {
			return true
		}
	}
	return false
}

func (r *domainRun) checkMX(ctx context.Context) []Check {
	c := newCheck("mx", groupMX, "MX record")
	c.Expected = fmt.Sprintf("%s MX 10 %s", r.name, r.s.mxHost)
	fix := r.name + ". IN MX 10 " + r.s.mxHost + "."
	if r.mxErr != nil {
		c.unknownErr("MX lookup failed", r.mxErr)
		return []Check{c}
	}
	if len(r.mxs) == 0 {
		c.set(Fail, "There is no MX record, so other servers cannot deliver mail for this domain.")
		c.Fix = fix
		return []Check{c, r.mxAddrCheck(ctx)}
	}
	ours := false
	for i, m := range r.mxs {
		c.Found = append(c.Found, fmt.Sprintf("%d %s", m.Pref, m.Host))
		if m.Host == "" || m.Host == "." {
			c.set(Fail, "The domain publishes a null MX (RFC 7505): it refuses all mail.")
			c.Fix = fix
			return []Check{c}
		}
		if r.isOurHost(ctx, m.Host) {
			ours = true
			if i > 0 && m.Pref > r.mxs[0].Pref {
				c.set(Warn, fmt.Sprintf("%s is listed, but %s has a lower preference and receives mail first.", m.Host, r.mxs[0].Host))
				c.Fix = "Give " + m.Host + " the lowest preference number or remove the other MX records: " + fix
			}
		}
	}
	if !ours {
		c.set(Fail, "No MX record points to this server ("+r.s.mxHost+").")
		c.Fix = fix
	} else if c.Status == OK {
		c.Summary = "Mail for the domain is delivered to this server."
	}
	return []Check{c, r.mxAddrCheck(ctx)}
}

// mxAddrCheck verifies that every MX host has A/AAAA records.
func (r *domainRun) mxAddrCheck(ctx context.Context) Check {
	c := newCheck("mx-address", groupMX, "MX host addresses")
	c.Expected = "Every MX host resolves to an IPv4 (A) and optionally IPv6 (AAAA) address."
	if len(r.mxs) == 0 {
		c.set(Unknown, "No MX hosts to resolve.")
		return c
	}
	var missing []string
	for _, m := range r.mxs {
		ips, err := r.d.IPs(ctx, m.Host)
		if err != nil {
			c.unknownErr(m.Host, err)
			return c
		}
		if len(ips) == 0 {
			missing = append(missing, m.Host)
			c.Found = append(c.Found, m.Host+": no A/AAAA record")
			continue
		}
		v4 := false
		for _, ip := range ips {
			v4 = v4 || ip.Is4()
			c.Found = append(c.Found, m.Host+" → "+ip.String())
		}
		if !v4 && c.Status == OK {
			c.set(Warn, m.Host+" has only IPv6 addresses; many senders deliver over IPv4 only.")
		}
	}
	if len(missing) > 0 {
		c.set(Fail, "MX host(s) without an address: "+strings.Join(missing, ", ")+".")
		if r.isOurHost(ctx, missing[0]) && len(r.ourIPs) > 0 {
			c.Fix = missing[0] + ". IN A " + r.ourIPs[0].String()
		} else {
			c.Fix = "Publish an A record for " + strings.Join(missing, ", ") + "."
		}
	} else if c.Status == OK {
		c.Summary = "All MX hosts resolve."
	}
	return c
}

func (r *domainRun) checkSPF(ctx context.Context) []Check {
	rec := newCheck("spf", groupSPF, "SPF record")
	mech := r.s.spfMech
	rec.Expected = txtRR(r.name, "v=spf1 "+mech+" -all")
	txt, err := r.d.TXT(ctx, r.name)
	if err != nil {
		rec.unknownErr("TXT lookup failed", err)
		return []Check{rec}
	}
	recs := spfRecords(txt)
	rec.Found = recs
	switch {
	case len(recs) == 0:
		rec.set(Fail, "There is no SPF record: receivers cannot tell which servers may send for the domain.")
		rec.Fix = rec.Expected
		return []Check{rec}
	case len(recs) > 1:
		rec.set(Fail, fmt.Sprintf("There are %d SPF records; receivers treat that as a permanent error (SPF fails for all mail). Merge them into one.", len(recs)))
		rec.Fix = txtRR(r.name, mergeSPF(recs[0], mech)) + " (and delete the other v=spf1 records)"
		return []Check{rec}
	}
	terms, problems := parseSPF(recs[0])
	if len(problems) > 0 {
		rec.set(Fail, "Syntax error: "+strings.Join(problems, "; ")+".")
		rec.Fix = txtRR(r.name, "v=spf1 "+mech+" -all")
	} else {
		rec.Summary = "One syntactically valid SPF record."
	}
	out := []Check{rec}

	// Lookup limit.
	lk := newCheck("spf-lookups", groupSPF, "SPF DNS lookups")
	lk.Expected = "At most 10 DNS-querying terms (include, a, mx, ptr, exists, redirect), counted through all includes."
	n, trail, err := countLookups(ctx, r.d, terms, 0, map[string]bool{r.name: true})
	lk.Found = append([]string{fmt.Sprintf("%d lookups", n)}, trail...)
	switch {
	case err != nil:
		lk.unknownErr(fmt.Sprintf("%d lookups counted before a failure", n), err)
	case n > 10:
		lk.set(Fail, fmt.Sprintf("The record needs %d DNS lookups; more than 10 is a permanent error at receivers.", n))
		lk.Fix = "Replace includes you no longer need with ip4:/ip6: ranges, or flatten them: " + txtRR(r.name, "v=spf1 "+mech+" -all")
	case n >= 8:
		lk.set(Warn, fmt.Sprintf("%d of 10 allowed DNS lookups used; one more include may break SPF.", n))
	default:
		lk.Summary = fmt.Sprintf("%d of 10 allowed DNS lookups.", n)
	}
	out = append(out, lk)

	// Our IPv4 is authorized.
	au := newCheck("spf-authorized", groupSPF, "This server may send")
	var v4 []netip.Addr
	for _, ip := range r.ourIPs {
		if ip.Is4() {
			v4 = append(v4, ip)
		}
	}
	if len(v4) == 0 {
		au.set(Unknown, "The server's public IPv4 address is not known.")
	} else {
		for _, ip := range v4 {
			res, err := spf.CheckHostWithSender(net.IP(ip.AsSlice()), r.s.helo, "postmaster@"+r.name,
				spf.WithContext(ctx), spf.WithResolver(spfResolver{r.d}))
			au.Found = append(au.Found, fmt.Sprintf("%s: %s", ip, res))
			au.Expected = "SPF result \"pass\" for " + ip.String()
			switch {
			case res == spf.Pass:
			case res == spf.TempError:
				au.unknownErr("SPF evaluation failed temporarily", err)
			default:
				au.set(Fail, fmt.Sprintf("SPF does not authorize this server (%s gives %q); mail from it will fail SPF.", ip, res))
				au.Fix = txtRR(r.name, mergeSPF(recs[0], mech))
			}
		}
		if au.Status == OK {
			au.Summary = "SPF passes for this server's IPv4 address."
		}
	}
	out = append(out, au)
	if pc, ok := r.checkPoolSPF(ctx, recs[0], mech); ok {
		out = append(out, pc)
	}

	// Policy for everyone else.
	al := newCheck("spf-all", groupSPF, "SPF policy for other senders")
	al.Expected = "-all (hard fail) or ~all (soft fail) at the end of the record."
	if t, ok := allTerm(terms); ok {
		al.Found = []string{string(t.Qual) + "all"}
		switch t.Qual {
		case '-':
			al.Summary = "-all: mail from other servers fails SPF."
		case '~':
			al.Summary = "~all: mail from other servers soft-fails. Fine together with DMARC; -all is stricter."
		case '?':
			al.set(Warn, "?all is neutral: SPF says nothing about other senders.")
			al.Fix = txtRR(r.name, strings.Replace(recs[0], "?all", "-all", 1))
		default:
			al.set(Fail, "+all allows every server on the internet to send as this domain.")
			al.Fix = txtRR(r.name, strings.Replace(strings.Replace(recs[0], "+all", "-all", 1), " all", " -all", 1))
		}
	} else if hasRedirect(terms) {
		al.Summary = "The policy is taken from the redirect= target."
	} else {
		al.set(Warn, "The record has no \"all\" mechanism, so mail from other servers is neutral.")
		al.Fix = txtRR(r.name, strings.TrimSpace(recs[0])+" -all")
	}
	out = append(out, al)
	return out
}

// checkPoolSPF: a customer domain whose owner sends through a sending pool
// (docs/BULK.md) must pass SPF from every address of that pool, each with
// its own EHLO name. ok is false when there is nothing to check.
func (r *domainRun) checkPoolSPF(ctx context.Context, rec, mech string) (Check, bool) {
	if r.dom == nil || r.dom.Kind != store.DomainUser || r.dom.OwnerUserID <= 0 {
		return Check{}, false
	}
	pol, err := r.s.st.SendPolicy(ctx, r.dom.OwnerUserID)
	if err != nil || pol.Pool == "" {
		return Check{}, false
	}
	c := newCheck("spf-pool", groupSPF, "Bulk addresses may send")
	pools, _ := sendpool.FromEnv(r.s.cfg.Getenv)
	p, ok := sendpool.Find(pools, pol.Pool)
	if !ok {
		c.set(Warn, "The owner's sending pool "+pol.Pool+" is not configured on this server; its mail waits in the queue.")
		return c, true
	}
	for _, ip := range p.IPs {
		res, err := spf.CheckHostWithSender(net.IP(ip.Addr.AsSlice()), ip.Host, "postmaster@"+r.name,
			spf.WithContext(ctx), spf.WithResolver(spfResolver{r.d}))
		c.Found = append(c.Found, fmt.Sprintf("%s (%s): %s", ip.Addr, ip.Host, res))
		switch {
		case res == spf.Pass:
		case res == spf.TempError:
			if c.Status == OK {
				c.unknownErr("SPF evaluation failed temporarily", err)
			}
		default:
			c.set(Fail, fmt.Sprintf("SPF does not authorize the bulk address %s (%q): the owner's bulk mail would fail SPF.", ip.Addr, res))
			c.Fix = txtRR(r.name, mergeSPF(rec, mech))
		}
	}
	c.Expected = "SPF result \"pass\" for every address of sending pool " + p.Name
	if c.Status == OK {
		c.Summary = "SPF passes for every address of sending pool " + p.Name + "."
	}
	return c, true
}

func hasRedirect(terms []spfTerm) bool {
	for _, t := range terms {
		if t.Mod && t.Name == "redirect" {
			return true
		}
	}
	return false
}

func (r *domainRun) checkDKIM(ctx context.Context) []Check {
	c := newCheck("dkim", groupDKIM, "DKIM key")
	if r.dom == nil {
		c.set(Unknown, "The domain is not hosted here, so there is no key of ours to compare.")
		return []Check{c}
	}
	if r.dom.DKIMPrivateKey == "" || r.dom.DKIMSelector == "" {
		if r.dom.Verified() {
			c.set(Fail, "The server has no DKIM key for this domain, so outgoing mail is not signed.")
			c.Fix = "Generate a DKIM key for the domain (Domains → DKIM)."
		} else {
			c.set(Unknown, "The domain is not verified yet; its DKIM key is created on verification.")
		}
		return []Check{c}
	}
	want, err := dkimkeys.TXTRecord(r.dom.DKIMPrivateKey)
	if err != nil {
		c.unknownErr("Our key cannot be read", err)
		return []Check{c}
	}
	host := r.dom.DKIMSelector + "._domainkey." + r.name
	c.Expected = txtRR(host, want)
	txt, err := r.d.TXT(ctx, host)
	if err != nil {
		c.unknownErr("TXT lookup of "+host+" failed", err)
		return []Check{c}
	}
	c.Found = txt
	wantP := tags(want)["p"]
	var keys []string
	for _, t := range txt {
		tg := tags(t)
		if p, ok := tg["p"]; ok {
			keys = append(keys, strings.Join(strings.Fields(p), ""))
		}
	}
	switch {
	case len(keys) == 0:
		c.set(Fail, "The DKIM key for selector "+r.dom.DKIMSelector+" is not published; receivers cannot verify our signatures.")
		c.Fix = c.Expected
	case len(keys) > 1:
		c.set(Fail, "More than one DKIM record at "+host+"; publish exactly one.")
		c.Fix = c.Expected
	case keys[0] == "":
		c.set(Fail, "The published key is empty (revoked).")
		c.Fix = c.Expected
	case keys[0] != wantP:
		c.set(Fail, "The published key does not match the key this server signs with.")
		c.Fix = c.Expected
	default:
		c.Summary = "Selector " + r.dom.DKIMSelector + " publishes the key this server signs with."
	}
	return []Check{c}
}

func (r *domainRun) dmarcFix() string {
	rua := r.s.dmarcRUA
	if rua == "" {
		rua = "postmaster@" + r.name
	}
	return txtRR("_dmarc."+r.name, "v=DMARC1; p=quarantine; rua=mailto:"+rua)
}

func (r *domainRun) checkDMARC(ctx context.Context) []Check {
	c := newCheck("dmarc", groupDMARC, "DMARC policy")
	host := "_dmarc." + r.name
	c.Expected = "One v=DMARC1 record at " + host + " with p=quarantine or p=reject, pct=100 and a rua= report address."
	txt, err := r.d.TXT(ctx, host)
	if err != nil {
		c.unknownErr("TXT lookup failed", err)
		return []Check{c}
	}
	recs := withPrefix(txt, "v=DMARC1")
	c.Found = recs
	switch {
	case len(recs) == 0:
		c.set(Fail, "There is no DMARC record: receivers apply no policy to mail that fails SPF and DKIM, and many treat the domain as less trustworthy.")
		c.Fix = r.dmarcFix()
		return []Check{c}
	case len(recs) > 1:
		c.set(Fail, "There is more than one DMARC record; receivers ignore all of them.")
		c.Fix = r.dmarcFix() + " (and delete the others)"
		return []Check{c}
	}
	t := tags(recs[0])
	var warns []string
	switch strings.ToLower(t["p"]) {
	case "reject", "quarantine":
	case "none":
		warns = append(warns, "p=none only monitors; spoofed mail is still delivered")
	case "":
		c.set(Fail, "The record has no p= policy tag, which makes it invalid.")
		c.Fix = r.dmarcFix()
		return []Check{c}
	default:
		c.set(Fail, "p="+t["p"]+" is not a valid policy (none, quarantine, reject).")
		c.Fix = r.dmarcFix()
		return []Check{c}
	}
	if p := t["pct"]; p != "" && p != "100" {
		warns = append(warns, "pct="+p+" applies the policy to only part of the failing mail")
	}
	if t["rua"] == "" {
		warns = append(warns, "no rua= address, so you get no aggregate reports")
	}
	facts := []string{"policy p=" + orDefault(t["p"], "?"), "subdomains sp=" + orDefault(t["sp"], t["p"]+" (inherited)"),
		"pct=" + orDefault(t["pct"], "100"), "DKIM alignment adkim=" + alignWord(t["adkim"]), "SPF alignment aspf=" + alignWord(t["aspf"]),
		"aggregate reports rua=" + orDefault(t["rua"], "(none)"), "forensic reports ruf=" + orDefault(t["ruf"], "(none)")}
	c.Found = append(c.Found, facts...)
	// External report destinations need an authorization record (RFC 7489 7.1).
	for _, u := range strings.Split(t["rua"]+","+t["ruf"], ",") {
		u = strings.TrimSpace(u)
		addr, ok := strings.CutPrefix(strings.ToLower(u), "mailto:")
		if !ok {
			continue
		}
		if i := strings.Index(addr, "!"); i >= 0 {
			addr = addr[:i]
		}
		_, rd, ok := strings.Cut(addr, "@")
		if !ok || rd == r.name || strings.HasSuffix(r.name, "."+rd) {
			continue
		}
		auth := r.name + "._report._dmarc." + rd
		v, err := r.d.TXT(ctx, auth)
		if err == nil && len(withPrefix(v, "v=DMARC1")) == 0 {
			warns = append(warns, rd+" has not authorized receiving reports for this domain ("+auth+" TXT \"v=DMARC1\" is missing), so they are dropped")
		}
	}
	if len(warns) > 0 {
		c.set(Warn, capitalize(strings.Join(warns, "; "))+".")
		fixed := "v=DMARC1; p=" + map[bool]string{true: "quarantine", false: strings.ToLower(t["p"])}[strings.EqualFold(t["p"], "none")]
		rua := t["rua"]
		if rua == "" {
			rua = "mailto:" + orDefault(r.s.dmarcRUA, "postmaster@"+r.name)
		}
		fixed += "; rua=" + rua
		for _, k := range []string{"ruf", "sp", "adkim", "aspf"} {
			if t[k] != "" {
				fixed += "; " + k + "=" + t[k]
			}
		}
		c.Fix = txtRR(host, fixed)
	} else {
		c.Summary = "DMARC policy p=" + strings.ToLower(t["p"]) + " with reports to " + t["rua"] + "."
	}
	return []Check{c}
}

func alignWord(v string) string {
	if strings.EqualFold(v, "s") {
		return "s (strict)"
	}
	return "r (relaxed)"
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// mtaSTSPolicy is a parsed .well-known/mta-sts.txt.
type mtaSTSPolicy struct {
	Version string
	Mode    string
	MX      []string
	MaxAge  int
}

func parseMTASTS(body string) mtaSTSPolicy {
	var p mtaSTSPolicy
	for _, line := range strings.Split(body, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "version":
			p.Version = v
		case "mode":
			p.Mode = strings.ToLower(v)
		case "mx":
			p.MX = append(p.MX, strings.ToLower(v))
		case "max_age":
			p.MaxAge, _ = strconv.Atoi(v)
		}
	}
	return p
}

// mxMatches reports whether host matches an MTA-STS mx pattern ("*." = one label).
func mxMatches(pattern, host string) bool {
	pattern, host = trimDot(pattern), trimDot(host)
	if rest, ok := strings.CutPrefix(pattern, "*."); ok {
		_, h, ok := strings.Cut(host, ".")
		return ok && h == rest
	}
	return pattern == host
}

func (r *domainRun) checkMTASTS(ctx context.Context) []Check {
	c := newCheck("mta-sts", groupTLS, "MTA-STS")
	host := "_mta-sts." + r.name
	c.Expected = "A v=STSv1 TXT record at " + host + " and a policy at https://mta-sts." + r.name + "/.well-known/mta-sts.txt listing your MX hosts, mode: enforce."
	fix := txtRR(host, "v=STSv1; id="+r.s.net.Now().UTC().Format("20060102T150405")) +
		" and mta-sts." + r.name + ". IN CNAME " + r.s.webHost + "."
	// A domain hosted here gets the policy this server serves (same for all
	// domains; its id is a digest of the policy text, see internal/domains).
	var ours *mailsec.MTASTSPolicy
	if r.dom != nil && r.s.st != nil {
		p := mailsec.PolicyFor(ctx, r.s.st, r.s.cfg)
		ours = &p
		c.Expected = txtRR(host, p.TXT()) + " (or a CNAME to _mta-sts." + r.s.mxHost + ") and mta-sts." + r.name +
			" pointing to " + r.s.webHost + ", which serves the policy (mode: " + p.Mode + ")."
		fix = txtRR(host, p.TXT()) + " and mta-sts." + r.name + ". IN CNAME " + r.s.webHost + "."
	}
	txt, err := r.d.TXT(ctx, host)
	if err != nil {
		c.unknownErr("TXT lookup failed", err)
		return []Check{c}
	}
	recs := withPrefix(txt, "v=STSv1")
	c.Found = recs
	if len(recs) == 0 {
		c.set(Warn, "MTA-STS is not set up (optional): senders may deliver to you without TLS if an attacker strips STARTTLS.")
		c.Fix = fix
		return []Check{c}
	}
	if len(recs) > 1 {
		c.set(Fail, "More than one v=STSv1 record; senders ignore MTA-STS.")
		c.Fix = fix
		return []Check{c}
	}
	if tags(recs[0])["id"] == "" {
		c.set(Fail, "The TXT record has no id= tag.")
		c.Fix = fix
		return []Check{c}
	}
	url := "https://mta-sts." + r.name + "/.well-known/mta-sts.txt"
	res, err := r.s.net.getPublic(ctx, url)
	if err != nil {
		c.set(Fail, "The policy cannot be fetched from "+url+": "+errText(err))
		c.Fix = "Serve the policy over HTTPS with a valid certificate: mta-sts." + r.name + ". IN CNAME " + r.s.webHost + "."
		return []Check{c}
	}
	if res.Status != 200 {
		c.set(Fail, fmt.Sprintf("%s answered HTTP %d.", url, res.Status))
		c.Fix = "mta-sts." + r.name + ". IN CNAME " + r.s.webHost + "."
		return []Check{c}
	}
	p := parseMTASTS(string(res.Body))
	c.Found = append(c.Found, "version: "+p.Version, "mode: "+p.Mode, "mx: "+strings.Join(p.MX, ", "), fmt.Sprintf("max_age: %d", p.MaxAge))
	if p.Version != "STSv1" || (p.Mode != "enforce" && p.Mode != "testing" && p.Mode != "none") || len(p.MX) == 0 {
		c.set(Fail, "The policy file is invalid (needs version: STSv1, mode, at least one mx line).")
		return []Check{c}
	}
	for _, m := range r.mxs {
		ok := false
		for _, pat := range p.MX {
			ok = ok || mxMatches(pat, m.Host)
		}
		if !ok {
			c.set(Fail, "MX host "+m.Host+" is not covered by the policy; senders that enforce MTA-STS will refuse to deliver to it.")
			c.Fix = "Add \"mx: " + m.Host + "\" to the policy."
			return []Check{c}
		}
	}
	switch p.Mode {
	case "enforce":
		c.Summary = "MTA-STS is enforced."
	case "testing":
		c.set(Warn, "MTA-STS is in testing mode: failures are only reported. Switch to mode: enforce once TLS reports are clean.")
	default:
		c.set(Warn, "MTA-STS policy mode is none (disabled).")
	}
	if ours != nil {
		switch {
		case p.Mode != ours.Mode || len(p.MX) != len(ours.MX):
			c.set(Warn, "The policy served at "+url+" (mode: "+p.Mode+") is not the one this server publishes (mode: "+ours.Mode+
				"); the reverse proxy may send mta-sts."+r.name+" somewhere else.")
			c.Fix = "Route mta-sts." + r.name + " to this server in the reverse proxy (with a certificate for it)."
		case tags(recs[0])["id"] != ours.ID:
			c.set(Warn, "The _mta-sts record carries an outdated id; senders keep a cached older policy until it expires.")
			c.Fix = fix
		}
	}
	return []Check{c}
}

func (r *domainRun) checkTLSRPT(ctx context.Context) []Check {
	c := newCheck("tls-rpt", groupTLS, "TLS reporting (TLS-RPT)")
	host := "_smtp._tls." + r.name
	want := txtRR(host, "v=TLSRPTv1; rua=mailto:"+orDefault(r.s.dmarcRUA, "postmaster@"+r.name))
	if r.dom != nil && r.s.st != nil {
		// Hosted here: the report mailbox that parses TLS-RPT (internal/dmarcreports).
		want = txtRR(host, mailsec.TLSRPTRecord(ctx, r.s.st, r.s.cfg, r.name))
	}
	c.Expected = want
	txt, err := r.d.TXT(ctx, host)
	if err != nil {
		c.unknownErr("TXT lookup failed", err)
		return []Check{c}
	}
	recs := withPrefix(txt, "v=TLSRPTv1")
	c.Found = recs
	switch {
	case len(recs) == 0:
		c.set(Warn, "No TLS-RPT record (optional): you get no reports about TLS failures when others deliver to you.")
		c.Fix = want
	case len(recs) > 1:
		c.set(Fail, "More than one TLS-RPT record; senders ignore them.")
		c.Fix = want
	case tags(recs[0])["rua"] == "":
		c.set(Fail, "The TLS-RPT record has no rua= destination.")
		c.Fix = want
	default:
		c.Summary = "TLS reports go to " + tags(recs[0])["rua"] + "."
	}
	return []Check{c}
}

// fcrdns checks ip: its PTR names, and whether one of them resolves back to ip.
func fcrdns(ctx context.Context, d dnsx, ip netip.Addr) (names []string, confirmed string, err error) {
	names, err = d.PTR(ctx, ip)
	var ne net.Error
	if err != nil && errors.As(err, &ne) && ne.Timeout() && ctx.Err() == nil {
		// The first reverse lookup after a restart can outlast the timeout
		// while the resolver walks in-addr.arpa from cold; ask once more.
		names, err = d.PTR(ctx, ip)
	}
	if err != nil {
		return nil, "", err
	}
	for _, n := range names {
		ips, err := d.IPs(ctx, n)
		if err != nil {
			continue
		}
		if slices.Contains(ips, ip) {
			return names, n, nil
		}
	}
	return names, "", nil
}

func (r *domainRun) checkPTR(ctx context.Context) []Check {
	c := newCheck("mx-ptr", groupPTR, "Reverse DNS of the MX hosts")
	c.Expected = "Every MX address has a PTR record whose name resolves back to the same address (FCrDNS)."
	if len(r.mxs) == 0 {
		c.set(Unknown, "No MX hosts to check.")
		return []Check{c}
	}
	var bad []string
	for _, m := range r.mxs {
		ips, err := r.d.IPs(ctx, m.Host)
		if err != nil {
			c.unknownErr(m.Host, err)
			return []Check{c}
		}
		for _, ip := range ips {
			names, ok, err := fcrdns(ctx, r.d, ip)
			switch {
			case err != nil:
				c.Found = append(c.Found, fmt.Sprintf("%s (%s): PTR lookup failed: %s", m.Host, ip, errText(err)))
			case len(names) == 0:
				c.Found = append(c.Found, fmt.Sprintf("%s (%s): no PTR record", m.Host, ip))
				bad = append(bad, ip.String())
			case ok == "":
				c.Found = append(c.Found, fmt.Sprintf("%s (%s): PTR %s does not resolve back", m.Host, ip, strings.Join(names, ", ")))
				bad = append(bad, ip.String())
			default:
				c.Found = append(c.Found, fmt.Sprintf("%s (%s): PTR %s ✓", m.Host, ip, ok))
			}
		}
	}
	if len(bad) > 0 {
		c.set(Warn, "Some MX addresses have no forward-confirmed reverse DNS: "+strings.Join(bad, ", ")+".")
		c.Fix = "Ask the owner of the IP range (your hosting provider) to set the PTR of " + bad[0] + " to the MX host name."
		if r.isOurHost(ctx, r.mxs[0].Host) {
			c.Status = Fail
			c.Fix = "Set the PTR (reverse DNS) of " + bad[0] + " to " + r.s.hostname + " in your hosting provider's panel."
		}
	} else {
		c.Summary = "All MX addresses have forward-confirmed reverse DNS."
	}
	return []Check{c}
}

func (r *domainRun) checkCAA(ctx context.Context) []Check {
	c := newCheck("caa", groupCAA, "CAA (certificate authorities)")
	c.Expected = "No CAA record, or one that allows letsencrypt.org (used for mta-sts." + r.name + ")."
	// RFC 8659: climb the tree until a CAA RRset is found.
	name := r.name
	for {
		a, err := r.d.r.Query(ctx, name, TypeCAA)
		if err != nil {
			c.unknownErr("CAA lookup of "+name+" failed", err)
			return []Check{c}
		}
		if len(a.RRs) > 0 {
			allowLE, anyIssue := false, false
			for _, rr := range a.RRs {
				c.Found = append(c.Found, fmt.Sprintf("%s CAA %d %s %q", name, rr.Flag, rr.Tag, rr.Text))
				if rr.Tag == "issue" {
					anyIssue = true
					ca, _, _ := strings.Cut(rr.Text, ";")
					if strings.EqualFold(strings.TrimSpace(ca), "letsencrypt.org") {
						allowLE = true
					}
				}
			}
			if anyIssue && !allowLE {
				c.set(Warn, "CAA at "+name+" does not allow Let's Encrypt, so certificates for mta-sts."+r.name+" cannot be issued.")
				c.Fix = name + ". IN CAA 0 issue \"letsencrypt.org\""
			} else {
				c.Summary = "CAA allows Let's Encrypt."
			}
			return []Check{c}
		}
		_, parent, ok := strings.Cut(name, ".")
		if !ok || !strings.Contains(parent, ".") {
			break
		}
		name = parent
	}
	c.Summary = "No CAA record: any certificate authority may issue certificates."
	return []Check{c}
}

func (r *domainRun) checkDNSSEC(ctx context.Context) []Check {
	c := newCheck("dnssec", groupDNSSEC, "DNSSEC")
	c.Expected = "The zone is signed and the resolver validates it (AD flag set)."
	a, err := r.d.r.Query(ctx, r.name, TypeSOA)
	if err != nil {
		if err == ErrServFail {
			c.set(Fail, "The resolver answers SERVFAIL: the zone's DNSSEC signatures are probably broken (bogus). Nothing in it resolves for validating senders.")
			c.Fix = "Re-sign the zone or remove the DS record at the registrar."
			return []Check{c}
		}
		c.unknownErr("SOA lookup failed", err)
		return []Check{c}
	}
	if a.AD {
		c.Summary = "The zone is DNSSEC-signed and validated."
		c.Found = []string{"AD flag set"}
		return []Check{c}
	}
	c.Found = []string{"AD flag not set"}
	c.set(Warn, "The zone is not DNSSEC-signed (or the resolver does not validate). Optional, but it protects MX and DANE records from spoofing.")
	c.Fix = "Enable DNSSEC at your DNS provider and publish the DS record at the registrar."
	return []Check{c}
}

// joinHost is net.JoinHostPort for a host and an int port.
func joinHost(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }
