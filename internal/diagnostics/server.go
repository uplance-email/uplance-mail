package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"blitiri.com.ar/go/spf"

	"uplancemail/internal/dkimkeys"
)

const groupServer = "server"

// publicIPs returns the server's public addresses: configured
// (UPLANCEMAIL_DIAGNOSTICS_PUBLIC_IP, UPLANCEMAIL_OUTBOUND_SOURCE_IP) or else
// the A/AAAA records of the hostname, and where they came from.
func (s *service) publicIPs(ctx context.Context) ([]netip.Addr, string) {
	if len(s.staticIPs) > 0 {
		return s.staticIPs, s.ipSource
	}
	ips, err := dnsx{s.net.DNS}.IPs(ctx, s.hostname)
	if err != nil {
		return nil, "DNS of " + s.hostname + " (" + err.Error() + ")"
	}
	var out []netip.Addr
	for _, ip := range ips {
		if ip.IsGlobalUnicast() && !ip.IsPrivate() {
			out = append(out, ip)
		}
	}
	return out, "A/AAAA of " + s.hostname
}

// CheckServer runs every mail server check.
func (s *service) CheckServer(ctx context.Context) *Report {
	start := s.net.Now()
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	ips, src := s.publicIPs(ctx)
	fns := []func(context.Context) []Check{
		func(ctx context.Context) []Check { return s.checkIdentity(ctx, ips, src) },
		func(ctx context.Context) []Check {
			out := make([]Check, len(mailPorts))
			var wg sync.WaitGroup
			for i, p := range mailPorts {
				wg.Add(1)
				go func() {
					defer wg.Done()
					out[i] = s.certCheck(ctx, s.hostname, p.port, p.mode, p.title)
				}()
			}
			wg.Wait()
			return out
		},
		func(ctx context.Context) []Check { return []Check{s.checkOpenRelay(ctx)} },
		func(ctx context.Context) []Check { return []Check{s.checkEgress(ctx)} },
		func(ctx context.Context) []Check { return []Check{s.checkHeloSPF(ctx, ips)} },
		func(ctx context.Context) []Check { return []Check{s.checkDKIMKeys(ctx)} },
		func(ctx context.Context) []Check { return []Check{s.checkQueue(ctx)} },
		func(ctx context.Context) []Check { return s.checkDisk(ctx) },
		func(ctx context.Context) []Check { return []Check{s.checkClamd(ctx)} },
		func(ctx context.Context) []Check { return s.checkResolver(ctx) },
		func(ctx context.Context) []Check { return []Check{s.checkClock(ctx)} },
		func(ctx context.Context) []Check { return []Check{s.checkDANE(ctx)} },
	}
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
	rep := &Report{Subject: s.hostname, CheckedAt: start.UTC(), Checks: []Check{}}
	for _, cs := range results {
		rep.Checks = append(rep.Checks, cs...)
	}
	rep.Status = worst(rep.Checks)
	rep.DurationMs = s.net.Now().Sub(start).Milliseconds()
	return rep
}

var mailPorts = []struct {
	port  int
	mode  string
	title string
}{
	{25, modeSMTPStartTLS, "SMTP 25 (MX) TLS"},
	{465, modeImplicit, "Submission 465 TLS"},
	{587, modeSMTPStartTLS, "Submission 587 STARTTLS"},
	{143, modeIMAPStartTLS, "IMAP 143 STARTTLS"},
	{993, modeImplicit, "IMAPS 993 TLS"},
}

// checkIdentity: public IPs, hostname → IP, PTR → hostname, FCrDNS.
func (s *service) checkIdentity(ctx context.Context, ips []netip.Addr, src string) []Check {
	d := dnsx{s.net.DNS}
	ipc := newCheck("public-ip", groupServer, "Public IP addresses")
	ipc.Expected = "The address(es) remote servers see; set UPLANCEMAIL_DIAGNOSTICS_PUBLIC_IP if detection is wrong."
	for _, ip := range ips {
		ipc.Found = append(ipc.Found, ip.String())
	}
	ipc.Found = append(ipc.Found, "source: "+src)
	if len(ips) == 0 {
		ipc.set(Unknown, "The public address could not be determined ("+src+").")
		return []Check{ipc}
	}
	ipc.Summary = "Detected from " + src + "."

	hc := newCheck("hostname", groupServer, "Hostname resolves to this server")
	hc.Expected = s.hostname + " has an A record with the public IPv4 address."
	fwd, err := d.IPs(ctx, s.hostname)
	if err != nil {
		hc.unknownErr("Lookup of "+s.hostname+" failed", err)
	} else {
		for _, ip := range fwd {
			hc.Found = append(hc.Found, s.hostname+" → "+ip.String())
		}
		var missing []string
		for _, ip := range ips {
			if !slices.Contains(fwd, ip) {
				missing = append(missing, ip.String())
			}
		}
		switch {
		case len(fwd) == 0:
			hc.set(Fail, s.hostname+" does not resolve.")
			hc.Fix = s.hostname + ". IN A " + ips[0].String()
		case len(missing) > 0:
			hc.set(Fail, s.hostname+" does not resolve to "+strings.Join(missing, ", ")+".")
			hc.Fix = s.hostname + ". IN " + map[bool]string{true: "A", false: "AAAA"}[ips[0].Is4()] + " " + missing[0]
		default:
			hc.Summary = s.hostname + " resolves to the public address."
		}
	}

	out := []Check{ipc, hc}
	for _, ip := range ips {
		c := newCheck("fcrdns-"+ip.String(), groupServer, "Reverse DNS of "+ip.String())
		c.Expected = "PTR " + ip.String() + " → " + s.hostname + ", and " + s.hostname + " → " + ip.String() + " (FCrDNS)."
		names, ok, err := fcrdns(ctx, d, ip)
		switch {
		case err != nil:
			c.unknownErr("PTR lookup failed", err)
		case len(names) == 0:
			c.set(Fail, "There is no PTR record for "+ip.String()+"; most large providers reject or junk such mail.")
			c.Fix = "Set the reverse DNS (PTR) of " + ip.String() + " to " + s.hostname + " in your hosting provider's panel."
		default:
			c.Found = append(c.Found, "PTR: "+strings.Join(names, ", "))
			if ok == "" {
				c.set(Fail, "The PTR name does not resolve back to "+ip.String()+".")
				c.Fix = "Set the PTR of " + ip.String() + " to " + s.hostname + " and make sure " + s.hostname + " resolves to it."
			} else if trimDot(ok) != trimDot(s.helo) {
				c.set(Warn, "FCrDNS passes for "+ok+", but the server greets as "+s.helo+". Use the same name for both.")
				c.Fix = "Set the PTR of " + ip.String() + " to " + s.helo + "."
			} else {
				c.Summary = "PTR " + ok + " matches the HELO name and resolves back."
			}
		}
		out = append(out, c)
	}
	return out
}

// checkOpenRelay tries to relay external → external through our public :25
// without authentication. It never sends DATA.
func (s *service) checkOpenRelay(ctx context.Context) Check {
	c := newCheck("open-relay", groupServer, "Open relay self-test")
	c.Expected = "RCPT TO an external address without authentication is refused."
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	conn, err := s.net.Dial(ctx, "tcp", joinHost(s.hostname, 25))
	if err != nil {
		c.unknownErr("Cannot connect to "+s.hostname+":25 (hairpin connections may be blocked)", err)
		return c
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	t := newTextConn(conn)
	step := func(cmd string) (int, string, error) {
		code, lines, err := t.smtpCmd(cmd)
		line := fmt.Sprintf("%s → %d %s", cmd, code, strings.Join(lines, " / "))
		c.Found = append(c.Found, line)
		return code, line, err
	}
	code, lines, err := t.smtpReply()
	if err != nil || code != 220 {
		c.unknownErr("No SMTP greeting", errors.Join(err, fmt.Errorf("%d %s", code, strings.Join(lines, " "))))
		return c
	}
	if code, _, err := step("EHLO " + probeEHLO); err != nil || code != 250 {
		c.set(Unknown, "EHLO was not accepted, the relay test could not run.")
		return c
	}
	code, _, err = step("MAIL FROM:<>")
	if err != nil {
		c.unknownErr("MAIL FROM failed", err)
		return c
	}
	if code >= 400 {
		c.Summary = "The unauthenticated sender was refused at MAIL FROM."
		_ = t.send("QUIT")
		return c
	}
	code, _, err = step("RCPT TO:<relay-test@" + s.relayTarget + ">")
	_, _, _ = t.smtpCmd("RSET")
	_ = t.send("QUIT")
	switch {
	case err != nil:
		c.unknownErr("RCPT TO failed", err)
	case code >= 200 && code < 300:
		c.set(Fail, "OPEN RELAY: the server accepted an external recipient without authentication. Spammers will abuse it within hours.")
		c.Fix = "Stop the server and fix the inbound recipient check: only local domains may be accepted on port 25."
	default:
		c.Summary = fmt.Sprintf("Relaying was refused (%d).", code)
	}
	return c
}

// checkEgress connects to a big provider's MX on port 25.
func (s *service) checkEgress(ctx context.Context) Check {
	c := newCheck("egress-25", groupServer, "Outbound port 25")
	c.Expected = "A 220 banner from the MX of " + s.egressDomain + " (the hosting provider does not block port 25)."
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	mxs, err := dnsx{s.net.DNS}.MX(ctx, s.egressDomain)
	if err != nil || len(mxs) == 0 {
		c.unknownErr("MX lookup of "+s.egressDomain+" failed", errors.Join(err, errors.New("no MX")))
		return c
	}
	host := mxs[0].Host
	conn, err := s.net.Dial(ctx, "tcp", joinHost(host, 25))
	if err != nil {
		if errors.Is(err, ErrOffline) {
			c.unknownErr("Not tested", err)
			return c
		}
		c.set(Fail, "Cannot connect to "+host+":25: "+err.Error()+". The hosting provider probably blocks outgoing port 25.")
		c.Fix = "Ask the hosting provider to unblock outbound TCP port 25, or relay through a smarthost."
		return c
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	t := newTextConn(conn)
	code, lines, err := t.smtpReply()
	if err != nil {
		c.set(Fail, "Connected to "+host+":25 but got no banner: "+err.Error())
		return c
	}
	_ = t.send("QUIT")
	c.Found = []string{fmt.Sprintf("%s: %d %s", host, code, strings.Join(lines, " / "))}
	if code != 220 {
		c.set(Warn, fmt.Sprintf("%s greeted with %d instead of 220; the server's IP may be blocked there.", host, code))
		return c
	}
	c.Summary = "Outbound SMTP works (" + host + " answered)."
	return c
}

// checkHeloSPF: the HELO name has an SPF record that passes for our IPs.
func (s *service) checkHeloSPF(ctx context.Context, ips []netip.Addr) Check {
	c := newCheck("helo-spf", groupServer, "SPF of the HELO name")
	want := "v=spf1 a -all"
	c.Expected = txtRR(s.helo, want)
	d := dnsx{s.net.DNS}
	txt, err := d.TXT(ctx, s.helo)
	if err != nil {
		c.unknownErr("TXT lookup failed", err)
		return c
	}
	recs := spfRecords(txt)
	c.Found = recs
	if len(recs) == 0 {
		c.set(Warn, "The HELO name "+s.helo+" has no SPF record; bounces (empty sender) are checked against it.")
		c.Fix = c.Expected
		return c
	}
	if len(recs) > 1 {
		c.set(Fail, "The HELO name has more than one SPF record.")
		c.Fix = c.Expected
		return c
	}
	for _, ip := range ips {
		res, _ := spf.CheckHostWithSender(net.IP(ip.AsSlice()), s.helo, "postmaster@"+s.helo,
			spf.WithContext(ctx), spf.WithResolver(spfResolver{d}))
		c.Found = append(c.Found, fmt.Sprintf("%s: %s", ip, res))
		if res == spf.TempError {
			c.set(Unknown, "SPF evaluation failed temporarily.")
		} else if res != spf.Pass && ip.Is4() {
			c.set(Fail, fmt.Sprintf("SPF of %s does not pass for %s (%s).", s.helo, ip, res))
			c.Fix = txtRR(s.helo, mergeSPF(recs[0], "ip4:"+ip.String()))
		}
	}
	if c.Status == OK {
		c.Summary = "SPF of " + s.helo + " passes for this server."
	}
	return c
}

func (s *service) checkDKIMKeys(ctx context.Context) Check {
	c := newCheck("dkim-keys", groupServer, "DKIM keys")
	c.Expected = "Every verified domain has a usable DKIM key."
	ds, err := s.st.ListDomains(ctx, 0)
	if err != nil {
		c.unknownErr("Cannot list domains", err)
		return c
	}
	var bad []string
	n := 0
	for _, d := range ds {
		if !d.Verified() {
			continue
		}
		n++
		if d.DKIMPrivateKey == "" || d.DKIMSelector == "" {
			bad = append(bad, d.Name+" (no key)")
			continue
		}
		if _, err := dkimkeys.Parse(d.DKIMPrivateKey); err != nil {
			bad = append(bad, d.Name+" (unreadable key)")
		}
	}
	c.Found = append(c.Found, fmt.Sprintf("%d verified domains", n))
	c.Found = append(c.Found, bad...)
	if len(bad) > 0 {
		c.set(Fail, fmt.Sprintf("%d verified domain(s) cannot sign mail: %s.", len(bad), strings.Join(bad, ", ")))
		c.Fix = "Generate a DKIM key for each of them (Domains → DKIM) and publish it."
		return c
	}
	c.Summary = fmt.Sprintf("All %d verified domains have a DKIM key.", n)
	return c
}

func (s *service) checkQueue(ctx context.Context) Check {
	c := newCheck("queue", groupServer, "Outbound queue")
	c.Expected = "Few waiting messages, none older than an hour."
	var n int64
	var oldest *int64
	err := s.st.Reader().QueryRowContext(ctx, `SELECT COUNT(DISTINCT r.message_id), MIN(m.created_at)
		FROM outbound_rcpts r JOIN outbound_messages m ON m.id = r.message_id WHERE r.status = 'queued'`).Scan(&n, &oldest)
	if err != nil {
		c.unknownErr("Cannot read the queue", err)
		return c
	}
	c.Found = []string{fmt.Sprintf("%d messages waiting", n)}
	if n == 0 || oldest == nil {
		c.Summary = "The queue is empty."
		return c
	}
	age := s.net.Now().Sub(time.UnixMilli(*oldest))
	c.Found = append(c.Found, "oldest: "+age.Round(time.Minute).String())
	switch {
	case age > 24*time.Hour || n > 1000:
		c.set(Fail, fmt.Sprintf("%d messages are waiting, the oldest for %s.", n, age.Round(time.Minute)))
		c.Fix = "Open Admin → Mail queue and look at the last errors."
	case age > time.Hour || n > 100:
		c.set(Warn, fmt.Sprintf("%d messages are waiting, the oldest for %s.", n, age.Round(time.Minute)))
		c.Fix = "Open Admin → Mail queue and look at the last errors."
	default:
		c.Summary = fmt.Sprintf("%d messages waiting, oldest %s.", n, age.Round(time.Second))
	}
	return c
}

func (s *service) checkDisk(ctx context.Context) []Check {
	c := newCheck("disk-free", groupServer, "Free disk space")
	c.Expected = "More than 10% and more than 2 GiB free on the data volume."
	free, total, err := diskFree(s.dataDir)
	if err != nil {
		c.unknownErr("Cannot read the file system", err)
	} else {
		pct := 100 * float64(free) / float64(max(total, 1))
		c.Found = []string{fmt.Sprintf("%s free of %s (%.1f%%)", fmtBytes(free), fmtBytes(total), pct)}
		switch {
		case pct < 5 || free < 1<<30:
			c.set(Fail, "The data volume is almost full; delivery will start failing.")
			c.Fix = "Free space or grow the volume holding " + s.dataDir + "."
		case pct < 10 || free < 2<<30:
			c.set(Warn, "The data volume is getting full.")
			c.Fix = "Free space or grow the volume holding " + s.dataDir + "."
		default:
			c.Summary = fmt.Sprintf("%s free (%.0f%%).", fmtBytes(free), pct)
		}
	}
	sz := newCheck("data-size", groupServer, "Data directory size")
	sz.Expected = "Informational."
	var total2, files int64
	err = filepath.WalkDir(s.dataDir, func(_ string, de fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if de.Type().IsRegular() {
			if fi, err := de.Info(); err == nil {
				total2 += fi.Size()
				files++
			}
		}
		return nil
	})
	if err != nil {
		sz.unknownErr("Cannot measure "+s.dataDir, err)
	} else {
		sz.Found = []string{fmt.Sprintf("%s in %d files", fmtBytes(total2), files)}
		sz.Summary = fmtBytes(total2) + " in " + s.dataDir + "."
	}
	return []Check{c, sz}
}

func fmtBytes(n int64) string {
	const u = 1024
	if n < u {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(u), 0
	for m := n / u; m >= u && exp < 4; m /= u {
		div *= u
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}

// clamdOff reports the server-wide switch UPLANCEMAIL_INBOUND_CLAMD_ADDR=off
// (or none): no virus scanning on this host by choice. It overrides any
// address in the settings, as in the inbound module.
func (s *service) clamdOff() bool {
	switch strings.ToLower(strings.TrimSpace(s.cfg.Getenv("UPLANCEMAIL_INBOUND_CLAMD_ADDR"))) {
	case "off", "none":
		return true
	}
	return false
}

// clamdAddr is the inbound module's clamd address (settings, else env).
func (s *service) clamdAddr(ctx context.Context) string {
	if s.clamdOff() {
		return ""
	}
	if v, ok, _ := s.st.GetSetting(ctx, "inbound.settings"); ok {
		var x struct {
			ClamdAddr *string `json:"clamdAddr"`
		}
		if json.Unmarshal([]byte(v), &x) == nil && x.ClamdAddr != nil {
			return strings.TrimSpace(*x.ClamdAddr)
		}
	}
	return strings.TrimSpace(s.cfg.Getenv("UPLANCEMAIL_INBOUND_CLAMD_ADDR"))
}

func (s *service) clamdCmd(ctx context.Context, addr, cmd string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := s.net.Dial(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write([]byte("z" + cmd + "\x00")); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(conn, 4096))
	if err != nil && len(b) == 0 {
		return "", err
	}
	return strings.TrimRight(string(b), "\x00\r\n "), nil
}

// parseClamdVersion splits "ClamAV 1.4.1/27470/Mon Nov 24 09:23:00 2025".
func parseClamdVersion(v string) (engine string, sigs string, date time.Time, ok bool) {
	parts := strings.SplitN(v, "/", 3)
	if len(parts) != 3 {
		return v, "", time.Time{}, false
	}
	t, err := time.Parse("Mon Jan _2 15:04:05 2006", strings.Join(strings.Fields(parts[2]), " "))
	if err != nil {
		t, err = time.Parse("Mon Jan 2 15:04:05 2006", strings.Join(strings.Fields(parts[2]), " "))
	}
	return parts[0], parts[1], t, err == nil
}

func (s *service) checkClamd(ctx context.Context) Check {
	c := newCheck("clamd", groupServer, "Virus scanner (clamd)")
	c.Expected = "clamd answers PONG and its signatures are less than 3 days old."
	if s.clamdOff() {
		c.Expected = "Virus scanning is turned off on this server."
		c.set(OK, "Virus scanning is turned off on this server (UPLANCEMAIL_INBOUND_CLAMD_ADDR=off); spam checks still run.")
		return c
	}
	addr := s.clamdAddr(ctx)
	if addr == "" {
		c.set(Warn, "No clamd address is configured, so mail is not scanned for viruses.")
		c.Fix = "Set UPLANCEMAIL_INBOUND_CLAMD_ADDR (e.g. clamav:3310) or the clamd address in Admin → Spam."
		return c
	}
	c.Found = []string{"address: " + addr}
	pong, err := s.clamdCmd(ctx, addr, "PING")
	if err != nil {
		if errors.Is(err, ErrOffline) {
			c.unknownErr("Not tested", err)
			return c
		}
		c.set(Fail, "clamd at "+addr+" is not reachable: "+err.Error()+". Mail is accepted unscanned.")
		c.Fix = "Start the clamav container and check the address."
		return c
	}
	if pong != "PONG" {
		c.set(Fail, fmt.Sprintf("clamd answered %q to PING.", pong))
		return c
	}
	ver, err := s.clamdCmd(ctx, addr, "VERSION")
	if err != nil {
		c.unknownErr("VERSION failed", err)
		return c
	}
	c.Found = append(c.Found, ver)
	engine, sigs, date, ok := parseClamdVersion(ver)
	if !ok {
		c.set(Warn, "clamd answers but reports no signature date: "+ver)
		return c
	}
	age := s.net.Now().Sub(date)
	c.Found = append(c.Found, "engine: "+engine, "signatures: "+sigs, fmt.Sprintf("signature age: %.1f days", age.Hours()/24))
	switch {
	case age > 7*24*time.Hour:
		c.set(Fail, fmt.Sprintf("The virus signatures are %d days old; freshclam is not updating.", int(age.Hours()/24)))
		c.Fix = "Check the freshclam log in the clamav container."
	case age > 3*24*time.Hour:
		c.set(Warn, fmt.Sprintf("The virus signatures are %d days old.", int(age.Hours()/24)))
		c.Fix = "Check the freshclam log in the clamav container."
	default:
		c.Summary = fmt.Sprintf("clamd %s, signatures %s from %s.", engine, sigs, date.Format("2006-01-02"))
	}
	return c
}

// checkResolver: the resolver answers and validates DNSSEC.
func (s *service) checkResolver(ctx context.Context) []Check {
	c := newCheck("resolver", groupServer, "DNS resolver")
	c.Expected = "The resolver (" + s.dnsServer + ") answers queries."
	c.Found = []string{"server: " + s.dnsServer}
	a, err := s.net.DNS.Query(ctx, s.signedName, TypeA)
	if err != nil {
		c.unknownErr("The resolver does not answer", err)
		if !errors.Is(err, ErrOffline) {
			c.Status = Fail
			c.Fix = "Check the resolver container / UPLANCEMAIL_INBOUND_DNS_SERVER."
		}
		return []Check{c}
	}
	c.Summary = "The resolver answers."
	v := newCheck("dnssec-validation", groupServer, "DNSSEC validation")
	v.Expected = "AD flag for " + s.signedName + " and SERVFAIL for the deliberately broken " + s.bogusName + "."
	v.Found = append(v.Found, fmt.Sprintf("%s: AD=%v", s.signedName, a.AD))
	_, berr := s.net.DNS.Query(ctx, s.bogusName, TypeA)
	v.Found = append(v.Found, fmt.Sprintf("%s: %s", s.bogusName, map[bool]string{true: "SERVFAIL", false: "resolved: " + errText(berr)}[errors.Is(berr, ErrServFail)]))
	switch {
	case a.AD && errors.Is(berr, ErrServFail):
		v.Summary = "The resolver validates DNSSEC."
	case a.AD:
		v.set(Warn, "The resolver sets AD but resolved a bogus name.")
	default:
		v.set(Warn, "The resolver does not validate DNSSEC; DANE and DNSSEC-protected answers cannot be trusted.")
		v.Fix = "Enable validation in the resolver (unbound: auto-trust-anchor-file / module-config \"validator iterator\")."
	}
	return []Check{c, v}
}

// checkClock compares our clock with the Date header of HTTPS servers.
func (s *service) checkClock(ctx context.Context) Check {
	c := newCheck("clock", groupServer, "Clock")
	c.Expected = "Within 10 seconds of the Date headers of well-known HTTPS servers."
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var skews []time.Duration
	var lastErr error
	for _, u := range s.timeURLs {
		before := s.net.Now()
		res, err := s.net.Get(ctx, u)
		if err != nil {
			lastErr = err
			continue
		}
		after := s.net.Now()
		d, err := time.Parse(time.RFC1123, res.Header.Get("Date"))
		if err != nil {
			lastErr = fmt.Errorf("%s: no Date header", u)
			continue
		}
		mid := before.Add(after.Sub(before) / 2)
		// Date has 1 s resolution: compare with the middle of that second.
		skew := mid.Sub(d.Add(500 * time.Millisecond))
		skews = append(skews, skew)
		c.Found = append(c.Found, fmt.Sprintf("%s: %+.1fs", u, skew.Seconds()))
	}
	if len(skews) == 0 {
		c.unknownErr("No time source reachable", lastErr)
		return c
	}
	slices.Sort(skews)
	skew := skews[len(skews)/2]
	abs := max(skew, -skew)
	switch {
	case abs > 2*time.Minute:
		c.set(Fail, fmt.Sprintf("The clock is off by %.0f seconds; TLS, DKIM expiry and TOTP break.", skew.Seconds()))
		c.Fix = "Enable NTP time sync on the host (timedatectl set-ntp true)."
	case abs > 10*time.Second:
		c.set(Warn, fmt.Sprintf("The clock is off by %.0f seconds.", skew.Seconds()))
		c.Fix = "Enable NTP time sync on the host (timedatectl set-ntp true)."
	default:
		c.Summary = fmt.Sprintf("The clock is accurate (%+.1fs).", skew.Seconds())
	}
	return c
}
