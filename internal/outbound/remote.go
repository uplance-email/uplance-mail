package outbound

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/textproto"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-smtp"

	"uplancemail/internal/dane"
)

// Resolver is the DNS seam (*net.Resolver implements it).
type Resolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// Dialer is the TCP seam (*net.Dialer implements it).
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// netDeps is everything remote delivery needs from the outside world. The
// zero value means "offline": remote recipients stay queued.
type netDeps struct {
	resolver     Resolver
	dialer       Dialer
	fetcher      PolicyFetcher  // MTA-STS policy download; nil = no MTA-STS
	roots        *x509.CertPool // nil = system roots
	allowPrivate bool           // permit MX addresses in loopback/private ranges (tests)
	dane         dane.Resolver  // validating resolver for DANE (dane.go); nil = no DANE
	// dialFrom returns a dialer bound to a pool's source address (pools.go);
	// nil = pool mail cannot be sent (it stays queued).
	dialFrom func(src net.IP) Dialer
}

func (n netDeps) online() bool { return n.resolver != nil && n.dialer != nil }

// realNet builds the production dependencies.
func realNet(o Options) netDeps {
	d := newSafeDialer(o) // refuses non-global addresses after resolution (netsafe.go)
	n := netDeps{resolver: net.DefaultResolver, dialer: d, fetcher: newHTTPPolicyFetcher(d)}
	n.dialFrom = func(src net.IP) Dialer { return newSourceDialer(o, src) }
	if o.DANE {
		// Its own dialer: the resolver is local (127.0.0.1), which the safe dialer refuses.
		n.dane = dane.NewClient(o.DNSServer)
	}
	return n
}

// outcome is the result of one delivery attempt for one recipient.
type outcome struct {
	ok        bool
	perm      bool
	code      int    // SMTP reply code (0 if none)
	status    string // enhanced status code
	text      string // human-readable diagnostic
	remoteMTA string
	local     bool
	// until: not attempted, held back by the pool's warm-up cap until then
	// (pools.go). No attempt is counted and it never bounces.
	until time.Time
	// eai: refused by us because the receiver lacks SMTPUTF8 (eai.go); it
	// does not count toward the account's bounce flag.
	eai bool
}

func (o outcome) diag() string {
	if o.code > 0 {
		return fmt.Sprintf("%d %s %s", o.code, o.status, o.text)
	}
	return o.text
}

func tempFail(status, format string, args ...any) outcome {
	return outcome{status: status, text: fmt.Sprintf(format, args...)}
}

func permFail(status, format string, args ...any) outcome {
	return outcome{perm: true, status: status, text: fmt.Sprintf(format, args...)}
}

// fromSMTPError classifies a server reply.
func fromSMTPError(err error, mta string) outcome {
	var se *smtp.SMTPError
	if errors.As(err, &se) {
		o := outcome{code: se.Code, perm: se.Code >= 500 && se.Code < 600, text: oneLine(se.Message), remoteMTA: mta}
		if ec := se.EnhancedCode; ec[0] > 0 && se.EnhancedCode != smtp.NoEnhancedCode {
			o.status = fmt.Sprintf("%d.%d.%d", ec[0], ec[1], ec[2])
		}
		if o.status == "" || (o.status[0] == '5') != o.perm {
			if o.perm {
				o.status = "5.0.0"
			} else {
				o.status = "4.0.0"
			}
		}
		return o
	}
	var te *textproto.Error
	if errors.As(err, &te) {
		return fromSMTPError(&smtp.SMTPError{Code: te.Code, EnhancedCode: parseEnhanced(te.Msg), Message: te.Msg}, mta)
	}
	return outcome{status: "4.4.2", text: oneLine(err.Error()), remoteMTA: mta}
}

func parseEnhanced(msg string) smtp.EnhancedCode {
	f := strings.SplitN(strings.Fields(msg + " x")[0], ".", 3)
	if len(f) != 3 {
		return smtp.NoEnhancedCode
	}
	var ec smtp.EnhancedCode
	for i, s := range f {
		n, err := strconv.Atoi(s)
		if err != nil {
			return smtp.NoEnhancedCode
		}
		ec[i] = n
	}
	return ec
}

// oneLine makes remote text safe for logs, JSON and DSNs.
func oneLine(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case r < 32 || r > 126:
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return truncate(strings.Join(strings.Fields(b.String()), " "), 900)
}

// remoteJob is one SMTP transaction: one message to some recipients that
// share a domain.
type remoteJob struct {
	domain   string
	mailFrom string
	rcpts    []string
	size     int64
	// write streams the complete message (with DKIM-Signature) to w.
	write func(w io.Writer) error
	// sts: the domain has an MTA-STS policy (set by deliverRemote); an
	// unverified certificate then counts as a TLS-RPT failure.
	sts bool
	// Pool mail (pools.go): the source address, its EHLO name, IPv4 only.
	// nil src = the main path, exactly as before.
	src  net.IP
	helo string
	ipv4 bool
	// eai: the transaction needs SMTPUTF8 (eai.go); eaiNone sends exactly
	// as before.
	eai eaiNeed
}

// heloName is the EHLO name of the job's connection.
func (q *Queue) heloName(job remoteJob) string {
	if job.helo != "" {
		return job.helo
	}
	return q.opts.Hostname
}

// tlsMemo remembers MX hosts whose TLS handshake failed so the next attempt
// goes plaintext right away (opportunistic TLS only).
type tlsMemo struct {
	mu  sync.Mutex
	bad map[string]time.Time
}

func (m *tlsMemo) broken(host string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.bad[host]
	return ok && now.Sub(t) < 6*time.Hour
}

func (m *tlsMemo) mark(host string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.bad == nil {
		m.bad = map[string]time.Time{}
	}
	m.bad[host] = now
}

// mxHosts resolves where mail for domain goes and whether that MX answer
// is DNSSEC-validated (DANE applies). With DANE on, the MX RRset and its
// secure flag come from the same validating-resolver answer (dane.go). A
// permanent outcome means the domain cannot receive mail at all.
func (q *Queue) mxHosts(ctx context.Context, n netDeps, domain string) ([]string, bool, *outcome) {
	var mxs []*net.MX
	secure := false
	var err error
	if n.dane != nil {
		mxs, secure, err = n.daneMX(ctx, domain)
	} else if mxs, err = n.resolver.LookupMX(ctx, domain); err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			mxs, err = nil, nil
		}
	}
	if err != nil {
		o := tempFail("4.4.3", "DNS lookup of MX for %s failed: %s", domain, oneLine(err.Error()))
		return nil, false, &o
	}
	hosts, fail := q.mxOrder(ctx, n, domain, mxs)
	return hosts, secure, fail
}

// mxOrder turns an MX RRset into the hosts to try, by preference (RFC 5321
// 5.1: null MX, implicit MX).
func (q *Queue) mxOrder(ctx context.Context, n netDeps, domain string, mxs []*net.MX) ([]string, *outcome) {
	if len(mxs) == 1 && (mxs[0].Host == "." || mxs[0].Host == "") {
		o := permFail("5.1.10", "Domain %s does not accept mail (null MX)", domain)
		return nil, &o
	}
	if len(mxs) == 0 {
		// RFC 5321 5.1: no MX → the domain itself is the implicit MX, if it
		// has an address.
		if _, err := n.resolver.LookupIPAddr(ctx, domain); err != nil {
			var de *net.DNSError
			if errors.As(err, &de) && de.IsNotFound {
				o := permFail("5.1.2", "Domain %s does not exist or has no mail server", domain)
				return nil, &o
			}
			o := tempFail("4.4.3", "DNS lookup for %s failed: %s", domain, oneLine(err.Error()))
			return nil, &o
		}
		return []string{domain}, nil
	}
	rand.Shuffle(len(mxs), func(i, j int) { mxs[i], mxs[j] = mxs[j], mxs[i] })
	sort.SliceStable(mxs, func(i, j int) bool { return mxs[i].Pref < mxs[j].Pref })
	var hosts []string
	seen := map[string]bool{}
	for _, mx := range mxs {
		h := strings.ToLower(strings.TrimSuffix(mx.Host, "."))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	if len(hosts) > q.opts.MaxMX {
		hosts = hosts[:q.opts.MaxMX]
	}
	return hosts, nil
}

// orderIPs filters and orders addresses according to IPMode.
func (q *Queue) orderIPs(addrs []net.IPAddr, allowPrivate bool) []net.IP {
	return orderIPsMode(addrs, allowPrivate, q.opts.IPMode)
}

func orderIPsMode(addrs []net.IPAddr, allowPrivate bool, mode string) []net.IP {
	var v4, v6 []net.IP
	for _, a := range addrs {
		ip := a.IP
		if !allowPrivate && !isPublicIP(ip) {
			continue
		}
		if ip.To4() != nil {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	switch mode {
	case "ipv4":
		return v4
	case "ipv6":
		return v6
	case "prefer-ipv6":
		return append(v6, v4...)
	default:
		return append(v4, v6...)
	}
}

// deliverRemote runs one SMTP transaction for job and returns an outcome
// per recipient (same order as job.rcpts).
func (q *Queue) deliverRemote(ctx context.Context, job remoteJob) []outcome {
	all := func(o outcome) []outcome {
		out := make([]outcome, len(job.rcpts))
		for i := range out {
			out[i] = o
		}
		return out
	}
	n := q.getNet()
	if !n.online() {
		return all(tempFail("4.4.1", "Remote delivery is disabled (offline mode)"))
	}
	hosts, mxSecure, fail := q.mxHosts(ctx, n, job.domain)
	if fail != nil {
		return all(*fail)
	}
	var pol *stsPolicy
	tlog := &tlsLog{domain: job.domain}
	defer q.saveTLS(ctx, tlog)
	if q.opts.MTASTS && n.fetcher != nil {
		var polFail string
		pol, polFail = q.sts.lookup(ctx, q, n, job.domain)
		if polFail != "" {
			tlog.add(pol, "", polFail) // RFC 8460 policy-level failure (fetch, HTTPS certificate, syntax)
		}
		if pol != nil && pol.Mode == "none" {
			pol = nil
		}
	}
	enforce := pol != nil && pol.Mode == "enforce"
	job.sts = pol != nil
	if pol != nil {
		// Hosts the policy does not list: skipped when enforced (RFC 8461
		// 5.1), tried anyway in testing mode; reported either way.
		var ok []string
		for _, h := range hosts {
			if pol.matches(h) {
				ok = append(ok, h)
			} else if enforce {
				tlog.add(pol, h, resultValidation)
			}
		}
		if enforce {
			if len(ok) == 0 {
				return all(tempFail("4.7.5", "No MX host of %s matches its MTA-STS policy", job.domain))
			}
			hosts = ok
		}
	}

	last := tempFail("4.4.1", "No mail server for %s could be reached", job.domain)
	tries := 0
	for _, host := range hosts {
		var dn *daneState
		if mxSecure {
			var fail *outcome
			if dn, fail = n.daneFor(ctx, host); fail != nil {
				last = *fail
				continue
			}
		}
		addrs, err := n.resolver.LookupIPAddr(ctx, host)
		if err != nil {
			last = tempFail("4.4.3", "DNS lookup of %s failed: %s", host, oneLine(err.Error()))
			continue
		}
		mode := q.opts.IPMode
		if job.ipv4 {
			mode = "ipv4"
		}
		ips := orderIPsMode(addrs, n.allowPrivate, mode)
		if len(ips) == 0 {
			last = tempFail("4.4.4", "Mail server %s has no usable address", host)
			continue
		}
		for i, ip := range ips {
			if i >= 2 || tries >= 10 || ctx.Err() != nil {
				break
			}
			tries++
			res, done := q.attempt(ctx, n, job, host, ip, enforce, false, dn)
			if res.tls != "" {
				result := res.tls
				if pol != nil && result == resultSuccess && !pol.matches(host) {
					result = resultValidation // testing mode: delivered, but the policy would refuse this MX
				}
				tlog.add(pol, host, result)
			}
			if !done && res.retryPlain {
				res, done = q.attempt(ctx, n, job, host, ip, false, true, nil)
			}
			if done {
				return res.rcpts
			}
			last = res.conn
		}
	}
	return all(last)
}

type attemptResult struct {
	rcpts      []outcome // set when the transaction reached MAIL FROM
	conn       outcome   // connection-level failure otherwise
	retryPlain bool      // TLS handshake failed; plaintext retry is allowed
	tls        string    // TLS-RPT result of the session (resultSuccess, a failure type, "" = no TLS attempt to report)
}

// attempt talks to one MX address. done reports whether the transaction
// produced per-recipient results (no other host should be tried). With dn
// (DANE) TLS is required and the certificate is checked against TLSA
// records instead of WebPKI.
func (q *Queue) attempt(ctx context.Context, n netDeps, job remoteJob, host string, ip net.IP, requireTLS, noTLS bool, dn *daneState) (ar attemptResult, done bool) {
	mtaSTS := job.sts
	why := "MTA-STS"
	if dn != nil {
		requireTLS, noTLS, why = true, false, "DANE"
	}
	tlsResult := ""
	defer func() {
		if ar.tls == "" {
			ar.tls = tlsResult
		}
	}()
	mta := host
	network := "tcp4"
	if ip.To4() == nil {
		network = "tcp6"
	}
	dialer := n.dialer
	if job.src != nil {
		// Pool mail leaves from its pool address only, never the main one.
		if n.dialFrom == nil {
			return attemptResult{conn: tempFail("4.3.5", "No dialer for the sending pool's address")}, false
		}
		dialer = n.dialFrom(job.src)
	}
	helo := q.heloName(job)
	dctx, cancel := context.WithTimeout(ctx, q.opts.DialTimeout)
	conn, err := dialer.DialContext(dctx, network, net.JoinHostPort(ip.String(), strconv.Itoa(q.opts.Port)))
	cancel()
	if err != nil {
		return attemptResult{conn: tempFail("4.4.1", "Connection to %s [%s] failed: %s", host, ip, oneLine(err.Error()))}, false
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer conn.Close()

	// Greeting, EHLO and STARTTLS are done by hand so that the first EHLO
	// already carries our hostname; go-smtp takes over on the final channel.
	// Both read through replyCap: textproto collects a reply, and each of
	// its lines, without any limit of its own.
	tp := textproto.NewConn(&replyCap{Conn: conn})
	step := func(expect int, cmd string) (string, error) {
		conn.SetDeadline(time.Now().Add(q.opts.CmdTimeout))
		if cmd != "" {
			if err := tp.PrintfLine("%s", cmd); err != nil {
				return "", err
			}
		}
		_, msg, err := tp.ReadResponse(expect)
		return msg, err
	}
	connFail := func(what string, err error) attemptResult {
		o := fromSMTPError(err, mta)
		o.perm = false // never bounce because one host misbehaves; try others, retry later
		if o.status == "" || o.status[0] == '5' {
			o.status = "4.4.2"
		}
		o.text = what + " " + host + ": " + o.text
		return attemptResult{conn: o}
	}
	if _, err := step(220, ""); err != nil {
		return connFail("Greeting from", err), false
	}
	ehlo, err := step(250, "EHLO "+helo)
	if err != nil {
		if _, err := step(250, "HELO "+helo); err != nil {
			return connFail("HELO rejected by", err), false
		}
	}
	hasTLS := false
	for _, l := range strings.Split(ehlo, "\n")[1:] {
		if strings.EqualFold(strings.TrimSpace(l), "STARTTLS") {
			hasTLS = true
		}
	}
	if !noTLS && !hasTLS {
		tlsResult = resultNoSTARTTLS
	}
	if requireTLS && !hasTLS {
		return attemptResult{conn: tempFail("4.7.4", "%s does not offer STARTTLS, required by %s", host, why), tls: tlsResult}, false
	}
	var final net.Conn = conn
	tlsInfo := "none"
	// A host whose TLS failed before is tried in plaintext right away, but
	// never when MTA-STS requires TLS.
	if hasTLS && !noTLS && (requireTLS || !q.tlsBad.broken(host, q.now())) {
		if _, err := step(220, "STARTTLS"); err != nil {
			if requireTLS {
				r := connFail("STARTTLS refused by", err)
				r.tls = resultNoSTARTTLS
				return r, false
			}
			return attemptResult{conn: tempFail("4.7.4", "STARTTLS refused by %s", host), retryPlain: true, tls: resultNoSTARTTLS}, false
		}
		var verr error
		cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, //nolint:gosec // verified below
			VerifyConnection: func(cs tls.ConnectionState) error {
				if dn != nil {
					verr = dn.verify(cs, host)
				} else {
					verr = verifyPeer(cs, host, n.roots)
				}
				if requireTLS && verr != nil {
					return verr
				}
				return nil
			}}
		tc := tls.Client(conn, cfg)
		conn.SetDeadline(time.Now().Add(q.opts.CmdTimeout))
		if err := tc.HandshakeContext(ctx); err != nil {
			result := tlsFailure(verr)
			if dn != nil {
				if verr != nil {
					result = resultTLSAInvalid
				}
				return attemptResult{conn: tempFail("4.7.5", "TLS with %s failed (DANE): %s", host, oneLine(err.Error())), tls: result}, false
			}
			if requireTLS {
				return attemptResult{conn: tempFail("4.7.5", "TLS with %s failed (MTA-STS enforce): %s", host, oneLine(err.Error())), tls: result}, false
			}
			q.tlsBad.mark(host, q.now())
			return attemptResult{conn: tempFail("4.7.0", "TLS handshake with %s failed: %s", host, oneLine(err.Error())), retryPlain: true, tls: result}, false
		}
		final = tc
		tlsInfo = tls.VersionName(tc.ConnectionState().Version)
		tlsResult = resultSuccess
		if dn != nil && len(dn.usable) > 0 {
			tlsInfo += " DANE verified"
		} else if dn != nil {
			tlsInfo += " DANE (no usable TLSA)"
		} else if verr == nil {
			tlsInfo += " verified"
		} else if mtaSTS {
			// MTA-STS testing mode: delivered, but the certificate would fail an enforced policy.
			tlsResult = tlsFailure(verr)
		}
	}
	// Otherwise the plaintext session continues; go-smtp repeats EHLO below.
	if tp.R.Buffered() > 0 {
		return attemptResult{conn: tempFail("4.5.0", "%s sent unexpected data (pipelining violation)", host)}, false
	}
	conn.SetDeadline(time.Time{})
	capped := &replyCap{Conn: final}
	c := smtp.NewClient(&greetedConn{Conn: capped, r: bufio.NewReader(io.MultiReader(strings.NewReader("220 resumed\r\n"), capped))})
	c.CommandTimeout = q.opts.CmdTimeout
	c.SubmissionTimeout = q.opts.DataTimeout
	defer c.Close()
	if err := c.Hello(helo); err != nil {
		return connFail("EHLO rejected by", err), false
	}
	q.log.Debug("connected", "domain", job.domain, "mx", host, "ip", ip.String(), "tls", tlsInfo)

	res := make([]outcome, len(job.rcpts))
	allRes := func(o outcome) (attemptResult, bool) {
		for i := range res {
			res[i] = o
		}
		return attemptResult{rcpts: res}, true
	}
	if max, ok := c.MaxMessageSize(); ok && max > 0 && job.size > int64(max) {
		return allRes(outcome{perm: true, status: "5.3.4", text: fmt.Sprintf("Message too large for %s (limit %d bytes)", host, max), remoteMTA: mta})
	}
	if job.eai != eaiNone {
		// RFC 6531 3.4: without SMTPUTF8 at the server the message cannot
		// go there; another MX of the same domain is not tried.
		if ok, _ := c.Extension("SMTPUTF8"); !ok {
			return allRes(eaiRefused(job.eai, mta))
		}
	}
	if err := c.Mail(job.mailFrom, &smtp.MailOptions{Size: job.size, UTF8: job.eai != eaiNone}); err != nil {
		o := fromSMTPError(err, mta)
		if o.code == 0 {
			return attemptResult{conn: o}, false
		}
		return allRes(o)
	}
	accepted := 0
	for i, r := range job.rcpts {
		if err := c.Rcpt(r, nil); err != nil {
			res[i] = fromSMTPError(err, mta)
			if res[i].code == 0 { // connection broke: nothing is final
				return allRes(res[i])
			}
			continue
		}
		res[i] = outcome{ok: true, remoteMTA: mta}
		accepted++
	}
	if accepted == 0 {
		c.Reset()
		c.Quit()
		return attemptResult{rcpts: res}, true
	}
	w, err := c.Data()
	if err != nil {
		return dataFail(res, fromSMTPError(err, mta))
	}
	if err := job.write(w); err != nil {
		// Our side failed (blob unreadable): abort without a final dot.
		conn.Close()
		return dataFail(res, tempFail("4.3.0", "Reading the queued message failed: %s", oneLine(err.Error())))
	}
	if err := w.Close(); err != nil {
		return dataFail(res, fromSMTPError(err, mta))
	}
	c.Quit()
	for i := range res {
		if res[i].ok {
			res[i].code, res[i].status, res[i].text = 250, "2.0.0", "Delivered to "+host+" ("+tlsInfo+")"
		}
	}
	return attemptResult{rcpts: res}, true
}

// dataFail applies a DATA-stage failure to every recipient that RCPT accepted.
func dataFail(res []outcome, o outcome) (attemptResult, bool) {
	for i := range res {
		if res[i].ok {
			res[i] = o
		}
	}
	return attemptResult{rcpts: res}, true
}

// verifyPeer checks the server certificate against WebPKI for host.
func verifyPeer(cs tls.ConnectionState, host string, roots *x509.CertPool) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("no server certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: inter})
	return err
}

// maxReplyBytes bounds what a remote server may send between two writes of
// ours: one reply to one command (RFC 5321 limits a line to 512 bytes; EHLO
// replies run to a few hundred). Without it a hostile MX could feed an
// endless reply line into memory until the command timeout.
const maxReplyBytes = 64 << 10

var errReplyTooLong = errors.New("reply too long")

// replyCap is a connection whose reads fail once maxReplyBytes have been
// read since our last write; every command (and the message data) we send
// starts a new budget.
type replyCap struct {
	net.Conn
	n int
}

func (c *replyCap) Read(p []byte) (int, error) {
	if c.n >= maxReplyBytes {
		return 0, errReplyTooLong
	}
	if len(p) > maxReplyBytes-c.n {
		p = p[:maxReplyBytes-c.n]
	}
	n, err := c.Conn.Read(p)
	c.n += n
	return n, err
}

func (c *replyCap) Write(p []byte) (int, error) {
	c.n = 0
	return c.Conn.Write(p)
}

// greetedConn replays a synthetic greeting in front of an established
// session so go-smtp's client can continue it.
type greetedConn struct {
	net.Conn
	r *bufio.Reader
}

func (g *greetedConn) Read(p []byte) (int, error) { return g.r.Read(p) }
