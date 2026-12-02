package domains

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/dkimkeys"
	"uplancemail/internal/store"
)

// Record states. "pending" = cannot apply yet (DKIM before verification).
const (
	StatusOK      = "ok"
	StatusWarn    = "warn"
	StatusError   = "error"
	StatusUnknown = "unknown"
	StatusPending = "pending"
)

// DNSRecord is one record the owner should publish, with what we found.
type DNSRecord struct {
	Key      string   `json:"key"`  // verify, mx, spf, dkim, dkim:<selector>, dmarc, mta-sts, mta-sts-host, tls-rpt, autoconfig, autodiscover
	Type     string   `json:"type"` // TXT, MX, CNAME
	Host     string   `json:"host"` // FQDN without trailing dot
	Value    string   `json:"value"`
	Priority int      `json:"priority,omitempty"` // MX only
	Required bool     `json:"required"`
	Purpose  string   `json:"purpose"`
	Status   string   `json:"status"`
	Found    []string `json:"found"`
	Problem  string   `json:"problem"`         // what is wrong and how to fix it; "" when ok
	Label    string   `json:"label,omitempty"` // display name when the key alone is not enough (extra DKIM keys)
}

// DNSReport is the result of checking all records of a domain.
type DNSReport struct {
	Domain    string      `json:"domain"`
	CheckedAt time.Time   `json:"checkedAt"`
	Status    string      `json:"status"` // worst status of the required records
	Records   []DNSRecord `json:"records"`
	Zone      string      `json:"zone"` // the records as a BIND zone snippet
}

// dmarcValue is the suggested DMARC policy.
func (s *service) dmarcValue(domain string) string {
	rua := s.dmarcRUA
	if rua == "" {
		rua = "postmaster@" + domain
	}
	return "v=DMARC1; p=quarantine; rua=mailto:" + rua
}

// Expected returns the records to publish for d, statuses not yet checked.
func (s *service) Expected(ctx context.Context, d *store.Domain) []DNSRecord {
	name := d.Name
	policy := PolicyFor(ctx, s.st, s.a.Cfg)
	recs := []DNSRecord{
		{Key: "verify", Type: "TXT", Host: name, Value: d.VerifyToken, Required: !d.Verified(),
			Purpose: "Proves that you own the domain. You may remove it once the domain is verified."},
		{Key: "mx", Type: "MX", Host: name, Value: s.mxHost, Priority: 10, Required: true,
			Purpose: "Sends mail for your domain to this server."},
		{Key: "spf", Type: "TXT", Host: name, Value: "v=spf1 " + s.spfMech + " -all", Required: true,
			Purpose: s.spfPurpose()},
		{Key: "dkim", Type: "TXT", Required: true, Purpose: "Publishes the key that signs your outgoing mail."},
		{Key: "dmarc", Type: "TXT", Host: "_dmarc." + name, Value: s.dmarcValue(name), Required: true,
			Purpose: "Tells receivers what to do with mail that fails SPF and DKIM, and where to send reports."},
		{Key: "mta-sts", Type: "TXT", Host: "_mta-sts." + name, Value: policy.TXT(),
			Purpose: "Optional: asks other servers to always use TLS when delivering to you (MTA-STS, policy mode " + policy.Mode +
				"). The id changes when this server's policy changes; instead of this TXT record you may publish a CNAME to _mta-sts." +
				s.mxHost + " if the server's admins publish the current id there."},
		{Key: "mta-sts-host", Type: "CNAME", Host: "mta-sts." + name, Value: s.webHost,
			Purpose: "Optional: serves the MTA-STS policy over HTTPS (a CNAME, or A/AAAA records with the same addresses as " + s.webHost + ")."},
		{Key: "tls-rpt", Type: "TXT", Host: "_smtp._tls." + name, Value: TLSRPTRecord(ctx, s.st, s.a.Cfg, name),
			Purpose: "Optional: other servers send daily reports about TLS problems delivering to you (TLS-RPT) to this address."},
		{Key: "autoconfig", Type: "CNAME", Host: "autoconfig." + name, Value: s.webHost,
			Purpose: "Optional: lets Thunderbird and others set up accounts automatically."},
		{Key: "autodiscover", Type: "CNAME", Host: "autodiscover." + name, Value: s.webHost,
			Purpose: "Optional: lets Outlook set up accounts automatically."},
	}
	dk := &recs[3]
	if d.DKIMPrivateKey != "" {
		dk.Host = d.DKIMSelector + "._domainkey." + name
		if v, err := dkimkeys.TXTRecord(d.DKIMPrivateKey); err == nil {
			dk.Value = v
		}
	} else {
		dk.Host = "<selector>._domainkey." + name
		dk.Status = StatusPending
		dk.Problem = "The DKIM key is created once the domain is verified."
	}
	// Keys of a rotation and an Ed25519 key go right after the main DKIM record.
	var extra []DNSRecord
	_, grace := dkimTiming(ctx, s.st, s.a.Cfg)
	for _, k := range s.dnsDKIMKeys(ctx, d) {
		r := DNSRecord{Key: "dkim:" + k.Selector, Type: "TXT", Host: k.Selector + "._domainkey." + name, Value: k.PublicTXT}
		switch {
		case k.State == KeyPending:
			r.Label = "DKIM (new key)"
			r.Purpose = "The next DKIM key (key rotation). Publish it next to the current one; signing switches to it only after " +
				"this record is verified and the switch is confirmed on the DKIM panel."
		case k.State == KeyRetiring:
			r.Label = "DKIM (previous key)"
			until := "the end of the grace period"
			if !k.RetireAfter.IsZero() {
				until = k.RetireAfter.UTC().Format("2006-01-02")
			}
			r.Purpose = "The replaced DKIM key, no longer used for signing. Keep it published until " + until +
				" so mail signed before the switch still verifies (" + fmtDays(days(grace)) + " grace period); then you may remove it."
		default: // active Ed25519
			r.Label = "DKIM (Ed25519)"
			r.Required = true
			r.Purpose = "The Ed25519 key: outgoing mail carries a second DKIM signature made with it (RFC 8463)."
		}
		extra = append(extra, r)
	}
	if len(extra) > 0 {
		recs = slices.Concat(recs[:4], extra, recs[4:])
	}
	return recs
}

// isExtraDKIM reports whether r is a record of dnsDKIMKeys.
func isExtraDKIM(r *DNSRecord) bool { return strings.HasPrefix(r.Key, "dkim:") }

// Check looks every record up and explains what is wrong.
func (s *service) Check(ctx context.Context, d *store.Domain) *DNSReport {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	recs := s.Expected(ctx, d)
	var wg sync.WaitGroup
	for i := range recs {
		r := &recs[i]
		if r.Status == StatusPending {
			r.Found = []string{}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.checkRecord(ctx, d, r, recs)
			if r.Found == nil {
				r.Found = []string{}
			}
		}()
	}
	wg.Wait()
	// SPF "mx" is fine when MX points here; decided after both are known.
	for i := range recs {
		if recs[i].Key == "spf" && recs[i].Status == "spf-mx" {
			if mxOK(recs) {
				recs[i].Status, recs[i].Problem = StatusOK, ""
				if len(recs[i].Found) == 1 && s.ownerHasPool(ctx, d) {
					s.poolSPFWarning(&recs[i], recs[i].Found[0])
				}
			} else {
				recs[i].Status = StatusError
				recs[i].Problem = "Your SPF record authorizes \"mx\", but your MX record does not point to " + s.mxHost +
					" yet. Fix the MX record, or add " + s.spfMech + " to the SPF record."
			}
		}
	}
	s.checkSTSCoverage(ctx, recs)
	rep := &DNSReport{Domain: d.Name, CheckedAt: time.Now().UTC(), Records: recs, Status: overall(recs), Zone: zone(recs)}
	return rep
}

// checkSTSCoverage flags a published MTA-STS record when the domain's MX
// hosts are not covered by the policy we serve: with mode enforce, senders
// would refuse to deliver to them.
func (s *service) checkSTSCoverage(ctx context.Context, recs []DNSRecord) {
	var mx, sts *DNSRecord
	for i := range recs {
		switch recs[i].Key {
		case "mx":
			mx = &recs[i]
		case "mta-sts":
			sts = &recs[i]
		}
	}
	if mx == nil || sts == nil || len(sts.Found) == 0 || sts.Status == StatusError {
		return
	}
	p := PolicyFor(ctx, s.st, s.a.Cfg)
	var bad []string
	for _, f := range mx.Found {
		host := f
		if _, h, ok := strings.Cut(f, " "); ok {
			host = h
		}
		if !p.Matches(host) {
			bad = append(bad, host)
		}
	}
	if len(bad) == 0 {
		return
	}
	msg := "Your MX host " + strings.Join(bad, ", ") + " is not listed in the MTA-STS policy (mx: " + strings.Join(p.MX, ", ") + "). "
	if p.Mode == "enforce" {
		sts.Status = StatusError
		sts.Problem = msg + "Senders that honour MTA-STS refuse to deliver to it. Point your MX to " + s.mxHost + ", or remove the _mta-sts record."
		return
	}
	if sts.Status == StatusOK {
		sts.Status = StatusWarn
	}
	sts.Problem = strings.TrimSpace(msg + "Point your MX to " + s.mxHost + " before the policy is enforced. " + sts.Problem)
}

func mxOK(recs []DNSRecord) bool {
	for _, r := range recs {
		if r.Key == "mx" {
			return r.Status == StatusOK || r.Status == StatusWarn
		}
	}
	return false
}

var statusRank = map[string]int{StatusOK: 0, StatusPending: 1, StatusUnknown: 2, StatusWarn: 3, StatusError: 4}

func overall(recs []DNSRecord) string {
	worst := StatusOK
	for _, r := range recs {
		if !r.Required || r.Status == StatusPending {
			continue
		}
		if statusRank[r.Status] > statusRank[worst] {
			worst = r.Status
		}
	}
	return worst
}

func zone(recs []DNSRecord) string {
	var b strings.Builder
	for _, r := range recs {
		if r.Value == "" || strings.HasPrefix(r.Host, "<") {
			continue
		}
		switch r.Type {
		case "MX":
			fmt.Fprintf(&b, "%s.\t3600\tIN\tMX\t%d %s.\n", r.Host, r.Priority, r.Value)
		case "CNAME":
			fmt.Fprintf(&b, "%s.\t3600\tIN\tCNAME\t%s.\n", r.Host, r.Value)
		case "TXT":
			fmt.Fprintf(&b, "%s.\t3600\tIN\tTXT\t%s\n", r.Host, quoteTXT(r.Value))
		}
	}
	return b.String()
}

// quoteTXT splits long values into 255-byte character-strings.
func quoteTXT(v string) string {
	var parts []string
	for len(v) > 255 {
		parts = append(parts, `"`+v[:255]+`"`)
		v = v[255:]
	}
	parts = append(parts, `"`+v+`"`)
	if len(parts) == 1 {
		return parts[0]
	}
	return "( " + strings.Join(parts, " ") + " )"
}

func lookupFailed(r *DNSRecord, err error) {
	r.Status = StatusUnknown
	if errors.Is(err, ErrOffline) {
		r.Problem = "Not checked: DNS lookups are disabled on this server."
		return
	}
	r.Problem = "The DNS lookup failed (" + err.Error() + "). Try again in a minute."
}

func trimDot(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }

func (s *service) checkRecord(ctx context.Context, d *store.Domain, r *DNSRecord, all []DNSRecord) {
	switch r.Type {
	case "MX":
		s.checkMX(ctx, r)
	case "CNAME":
		s.checkCNAME(ctx, r)
	case "TXT":
		txt, err := s.dns.LookupTXT(ctx, r.Host)
		if err != nil {
			lookupFailed(r, err)
			return
		}
		switch r.Key {
		case "verify":
			checkVerify(r, txt, d)
		case "spf":
			s.checkSPF(r, txt, s.ownerHasPool(ctx, d))
		case "dkim":
			checkDKIM(r, txt)
		case "dmarc":
			checkTagged(r, txt, "v=DMARC1", "DMARC")
			if r.Status == StatusOK {
				if p := tagValue(r.Found[0], "p"); p == "" {
					r.Status, r.Problem = StatusError, "Your DMARC record has no policy (p=). Use: "+r.Value
				} else if strings.EqualFold(p, "none") {
					r.Status, r.Problem = StatusWarn, "Your DMARC policy is p=none: failing mail is still delivered. "+
						"Once your mail passes SPF and DKIM, switch to p=quarantine."
				}
			}
		case "mta-sts":
			checkTagged(r, txt, "v=STSv1", "MTA-STS")
			if r.Status == StatusOK {
				want := tagValue(r.Value, "id")
				if id := tagValue(r.Found[0], "id"); id == "" {
					r.Status, r.Problem = StatusError, "Your MTA-STS record has no id=, so senders ignore it. Use: "+r.Value
				} else if id != want {
					r.Status = StatusWarn
					r.Problem = "Your MTA-STS record carries an outdated id (" + id + "): senders that cached the old policy keep it " +
						"until it expires. Replace the value with: " + r.Value
				}
			}
		case "tls-rpt":
			checkTagged(r, txt, "v=TLSRPTv1", "TLS-RPT")
			if r.Status == StatusOK && tagValue(r.Found[0], "rua") == "" {
				r.Status, r.Problem = StatusError, "Your TLS-RPT record has no rua= address. Use: "+r.Value
			}
		default:
			if isExtraDKIM(r) {
				checkExtraDKIM(r, txt)
			}
		}
	}
}

func (s *service) checkMX(ctx context.Context, r *DNSRecord) {
	mxs, err := s.dns.LookupMX(ctx, r.Host)
	if err != nil {
		lookupFailed(r, err)
		return
	}
	slices.SortStableFunc(mxs, func(a, b *net.MX) int { return int(a.Pref) - int(b.Pref) })
	ours := false
	for _, mx := range mxs {
		r.Found = append(r.Found, fmt.Sprintf("%d %s", mx.Pref, trimDot(mx.Host)))
		if trimDot(mx.Host) == s.mxHost {
			ours = true
		}
	}
	switch {
	case len(mxs) == 0:
		r.Status = StatusError
		r.Problem = fmt.Sprintf("There is no MX record. Add one for %s pointing to %s.", r.Host, s.mxHost)
	case !ours:
		r.Status = StatusError
		r.Problem = fmt.Sprintf("Your MX record points to %s, not to %s. Replace it, or mail keeps going to your old provider.",
			trimDot(mxs[0].Host), s.mxHost)
	case len(mxs) > 1:
		r.Status = StatusWarn
		r.Problem = fmt.Sprintf("Other MX records exist besides %s. Remove them unless they are backups that forward here; "+
			"servers with a lower preference number receive mail first.", s.mxHost)
	default:
		r.Status = StatusOK
	}
}

func (s *service) checkCNAME(ctx context.Context, r *DNSRecord) {
	target, err := s.dns.LookupCNAME(ctx, r.Host)
	if err != nil {
		lookupFailed(r, err)
		return
	}
	if target != "" && trimDot(target) == r.Value {
		r.Found = []string{trimDot(target)}
		r.Status = StatusOK
		return
	}
	// No CNAME, or one to another name: fine when the name ends up at the
	// same addresses as the target (A/AAAA records, or a CNAME chain).
	have, err1 := s.dns.LookupHost(ctx, r.Host)
	want, err2 := s.dns.LookupHost(ctx, r.Value)
	if target != "" {
		r.Found = []string{trimDot(target)}
	} else {
		r.Found = append([]string{}, have...)
	}
	if err1 == nil && err2 == nil && len(have) > 0 && sameAddrs(have, want) {
		r.Status = StatusOK
		return
	}
	switch {
	case target == "" && len(have) == 0:
		r.Status = StatusWarn
		r.Problem = fmt.Sprintf("No CNAME found. Add %s pointing to %s.", r.Host, r.Value)
	case target == "":
		r.Status = StatusError
		r.Problem = fmt.Sprintf("%s has addresses (%s) other than %s. Replace them with a CNAME to %s.", r.Host,
			strings.Join(have, ", "), r.Value, r.Value)
	default:
		r.Status = StatusError
		r.Problem = fmt.Sprintf("%s points to %s; it must point to %s.", r.Host, trimDot(target), r.Value)
	}
}

// sameAddrs reports whether every address of have is one of want's.
func sameAddrs(have, want []string) bool {
	if len(want) == 0 {
		return false
	}
	for _, h := range have {
		if !slices.Contains(want, h) {
			return false
		}
	}
	return true
}

func checkVerify(r *DNSRecord, txt []string, d *store.Domain) {
	for _, t := range txt {
		if strings.HasPrefix(strings.TrimSpace(t), store.VerifyTokenPrefix) {
			r.Found = append(r.Found, t)
			if strings.TrimSpace(t) == d.VerifyToken {
				r.Status = StatusOK
				return
			}
		}
	}
	if d.Verified() {
		r.Status, r.Problem = StatusOK, ""
		return
	}
	if len(r.Found) > 0 {
		r.Status = StatusError
		r.Problem = "A verification record exists but holds a different code. Replace it with the value shown here."
		return
	}
	r.Status = StatusError
	r.Problem = fmt.Sprintf("No verification record yet. Add a TXT record on %s with the value shown here. DNS changes can take a while to appear.", r.Host)
}

// spfPurpose explains the SPF record: the include covers every address the
// server sends from; the older a: entry still works for normal mail.
func (s *service) spfPurpose() string {
	p := "Allows this server to send mail as your domain."
	if s.spfInclude != "" && s.spfMech == "include:"+s.spfInclude {
		p += " " + s.spfMech + " covers all of the server's sending addresses (also those for bulk mail); a record with a:" +
			s.mxHost + " from before keeps working for normal mail, but the include is recommended."
	}
	return p
}

// ownerHasPool reports whether the domain's owner sends through a sending
// pool (docs/BULK.md): its SPF record must then cover the pool addresses.
func (s *service) ownerHasPool(ctx context.Context, d *store.Domain) bool {
	if d.Kind != store.DomainUser || d.OwnerUserID <= 0 {
		return false
	}
	p, err := s.st.SendPolicy(ctx, d.OwnerUserID)
	return err == nil && p.Pool != ""
}

// poolSPFWarning: the record allows the main server only, but the owner's
// bulk mail leaves from the pool's addresses, where it would fail SPF.
func (s *service) poolSPFWarning(r *DNSRecord, spf string) {
	r.Status = StatusWarn
	r.Value = replaceSPFTerms(spf, s.spfMech, "a:"+s.mxHost, "include:"+s.mxHost, "mx")
	r.Problem = "Your account sends bulk mail from additional server addresses, which this SPF record does not cover. Use " +
		s.spfMech + " instead of the a:/mx entry for this server; the value shown here is your record changed that way."
}

// replaceSPFTerms puts mech in place of the first of old (with any
// qualifier) and drops the others; without any of them it adds mech.
func replaceSPFTerms(spf, mech string, old ...string) string {
	var out []string
	placed := false
	for _, t := range strings.Fields(spf) {
		lt := strings.TrimLeft(strings.ToLower(t), "+")
		if slices.Contains(old, lt) {
			if !placed {
				out, placed = append(out, mech), true
			}
			continue
		}
		out = append(out, t)
	}
	if !placed {
		return mergeSPF(spf, mech)
	}
	return strings.Join(out, " ")
}

func (s *service) checkSPF(r *DNSRecord, txt []string, pool bool) {
	for _, t := range txt {
		if isSPF(t) {
			r.Found = append(r.Found, t)
		}
	}
	switch len(r.Found) {
	case 0:
		r.Status = StatusError
		r.Problem = "There is no SPF record. Add a TXT record with the value shown here."
		return
	case 1:
	default:
		r.Status = StatusError
		r.Problem = "There are several SPF records; receivers then ignore all of them. Merge them into one."
		return
	}
	spf := r.Found[0]
	terms := strings.Fields(strings.ToLower(spf))
	need := strings.Fields(strings.ToLower(s.spfMech))
	has := func(t string) bool { return slices.Contains(terms, t) || slices.Contains(terms, "+"+t) }
	// full: the record covers every address the server sends from (the
	// include of _spf.<platform domain>, or the configured mechanism);
	// legacy: only the main server (the a: of the MX host, as recommended
	// before sending pools existed), still fine for normal mail.
	full := len(need) > 0
	for _, n := range need {
		if !has(n) {
			full = false
		}
	}
	if s.spfInclude != "" && has("include:"+s.spfInclude) {
		full = true
	}
	legacy := !full && (has("a:"+s.mxHost) || has("include:"+s.mxHost))
	if !full && !legacy && has("mx") {
		r.Status = "spf-mx" // resolved against the MX result in Check
		return
	}
	if !full && !legacy {
		r.Value = mergeSPF(spf, s.spfMech)
		r.Status = StatusError
		r.Problem = "Your SPF record does not allow this server to send for your domain. Add " + s.spfMech +
			" to it; the value shown here is your record with that added."
		return
	}
	r.Value = spf
	if legacy && pool {
		s.poolSPFWarning(r, spf)
		return
	}
	for _, t := range terms {
		if t == "+all" || t == "all" || t == "?all" {
			r.Status = StatusWarn
			r.Problem = "Your SPF record ends in " + t + ", which lets anyone send as your domain. Use ~all or -all."
			return
		}
	}
	r.Status = StatusOK
}

func isSPF(t string) bool {
	t = strings.ToLower(strings.TrimSpace(t))
	return t == "v=spf1" || strings.HasPrefix(t, "v=spf1 ")
}

// mergeSPF inserts mech before the record's "all"/"redirect" term.
func mergeSPF(spf, mech string) string {
	terms := strings.Fields(spf)
	for i, t := range terms {
		lt := strings.ToLower(t)
		if strings.HasSuffix(lt, "all") && len(lt) <= 4 || strings.HasPrefix(lt, "redirect=") {
			return strings.Join(slices.Concat(terms[:i], []string{mech}, terms[i:]), " ")
		}
	}
	return strings.Join(append(terms, mech), " ")
}

// tagValue reads tag t from a "k=v; k=v" record.
func tagValue(rec, t string) string {
	for _, part := range strings.Split(rec, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), t) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func checkDKIM(r *DNSRecord, txt []string) {
	want := strings.Join(strings.Fields(tagValue(r.Value, "p")), "")
	for _, t := range txt {
		if tagValue(t, "p") == "" && !strings.Contains(strings.ToLower(t), "v=dkim1") {
			continue
		}
		r.Found = append(r.Found, t)
		if strings.Join(strings.Fields(tagValue(t, "p")), "") == want {
			r.Status = StatusOK
			return
		}
	}
	r.Status = StatusError
	if len(r.Found) == 0 {
		r.Problem = fmt.Sprintf("No DKIM key found at %s. Add a TXT record there with the value shown here.", r.Host)
		return
	}
	r.Problem = "The DKIM record holds a different key. Replace its value with the one shown here (copy it whole; " +
		"some DNS providers cut long values)."
}

// checkExtraDKIM checks a rotation or Ed25519 key record: the key must be
// published (and, for Ed25519, carry k=ed25519).
func checkExtraDKIM(r *DNSRecord, txt []string) {
	checkDKIM(r, txt)
	ed := strings.EqualFold(tagValue(r.Value, "k"), "ed25519")
	if r.Status == StatusOK && ed {
		for _, t := range r.Found {
			if strings.Join(strings.Fields(tagValue(t, "p")), "") == strings.Join(strings.Fields(tagValue(r.Value, "p")), "") &&
				!strings.EqualFold(tagValue(t, "k"), "ed25519") {
				r.Status = StatusError
				r.Problem = "The record has the key but not k=ed25519; receivers then read it as an RSA key. Use the value shown here."
			}
		}
	}
	if r.Status != StatusOK && strings.HasPrefix(r.Label, "DKIM (previous") {
		r.Status = StatusWarn
		r.Problem = "The previous key's record is gone already. Mail signed with it shortly before the switch may now fail DKIM " +
			"verification; it is harmless otherwise."
	}
}

// checkTagged requires exactly one TXT record starting with prefix.
func checkTagged(r *DNSRecord, txt []string, prefix, what string) {
	for _, t := range txt {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), strings.ToLower(prefix)) {
			r.Found = append(r.Found, t)
		}
	}
	switch {
	case len(r.Found) == 1:
		r.Status = StatusOK
	case len(r.Found) > 1:
		r.Status = StatusError
		r.Problem = fmt.Sprintf("There are several %s records at %s; keep exactly one.", what, r.Host)
	case r.Required:
		r.Status = StatusError
		r.Problem = fmt.Sprintf("No %s record found. Add a TXT record on %s with the value shown here.", what, r.Host)
	default:
		r.Status = StatusWarn
		r.Problem = fmt.Sprintf("Not set up (optional). Add a TXT record on %s with the value shown here.", r.Host)
	}
}
