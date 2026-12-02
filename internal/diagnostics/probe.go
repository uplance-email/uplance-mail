package diagnostics

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// textConn is a line-based protocol client over a raw connection.
type textConn struct {
	c net.Conn
	r *bufio.Reader
}

func newTextConn(c net.Conn) *textConn { return &textConn{c: c, r: bufio.NewReader(c)} }

func (t *textConn) line() (string, error) {
	s, err := t.r.ReadString('\n')
	if err != nil && s == "" {
		return "", err
	}
	if len(s) > 4096 {
		return "", errors.New("reply line too long")
	}
	return strings.TrimRight(s, "\r\n"), nil
}

func (t *textConn) send(cmd string) error {
	_, err := t.c.Write([]byte(cmd + "\r\n"))
	return err
}

// smtpReply reads one (possibly multi-line) SMTP reply.
func (t *textConn) smtpReply() (code int, lines []string, err error) {
	for i := 0; i < 100; i++ {
		l, err := t.line()
		if err != nil {
			return 0, lines, err
		}
		if len(l) < 3 {
			return 0, lines, fmt.Errorf("malformed SMTP reply %q", l)
		}
		var c int
		if _, err := fmt.Sscanf(l[:3], "%d", &c); err != nil {
			return 0, lines, fmt.Errorf("malformed SMTP reply %q", l)
		}
		text := ""
		if len(l) > 4 {
			text = l[4:]
		}
		lines = append(lines, text)
		if len(l) == 3 || l[3] == ' ' {
			return c, lines, nil
		}
	}
	return 0, lines, errors.New("SMTP reply too long")
}

func (t *textConn) smtpCmd(cmd string) (int, []string, error) {
	if err := t.send(cmd); err != nil {
		return 0, nil, err
	}
	return t.smtpReply()
}

// imapTagged reads lines until the tagged reply of tag and returns it and
// the untagged lines before it.
func (t *textConn) imapTagged(tag string) (string, []string, error) {
	var untagged []string
	for i := 0; i < 100; i++ {
		l, err := t.line()
		if err != nil {
			return "", untagged, err
		}
		if strings.HasPrefix(l, tag+" ") {
			return l[len(tag)+1:], untagged, nil
		}
		untagged = append(untagged, l)
	}
	return "", untagged, errors.New("IMAP reply too long")
}

// TLS modes of the mail ports.
const (
	modeSMTPStartTLS = "smtp-starttls"
	modeIMAPStartTLS = "imap-starttls"
	modeImplicit     = "implicit"
)

// tlsProbe is the outcome of connecting to one port and handshaking.
type tlsProbe struct {
	Banner   string
	StartTLS bool // offered (STARTTLS modes only)
	State    *tls.ConnectionState
}

// probe connects to host:port, upgrades to TLS as the mode requires and
// returns the server's certificates. The certificate is not verified here.
func (s *service) probe(ctx context.Context, host string, port int, mode string) (*tlsProbe, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	raw, err := s.net.Dial(ctx, "tcp", joinHost(host, port))
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	res := &tlsProbe{}
	conn := raw
	switch mode {
	case modeSMTPStartTLS:
		t := newTextConn(raw)
		code, lines, err := t.smtpReply()
		if err != nil {
			return nil, fmt.Errorf("no SMTP greeting: %w", err)
		}
		res.Banner = fmt.Sprintf("%d %s", code, strings.Join(lines, " / "))
		if code != 220 {
			return res, fmt.Errorf("greeting %s", res.Banner)
		}
		code, lines, err = t.smtpCmd("EHLO " + probeEHLO)
		if err != nil || code != 250 {
			return res, fmt.Errorf("EHLO refused (%d): %v", code, err)
		}
		for _, l := range lines[1:] {
			if strings.EqualFold(strings.Fields(l + " x")[0], "STARTTLS") {
				res.StartTLS = true
			}
		}
		if !res.StartTLS {
			_ = t.send("QUIT")
			return res, errors.New("STARTTLS is not offered")
		}
		if code, _, err = t.smtpCmd("STARTTLS"); err != nil || code != 220 {
			return res, fmt.Errorf("STARTTLS refused (%d): %v", code, err)
		}
	case modeIMAPStartTLS:
		t := newTextConn(raw)
		g, err := t.line()
		if err != nil {
			return nil, fmt.Errorf("no IMAP greeting: %w", err)
		}
		res.Banner = g
		if !strings.HasPrefix(strings.ToUpper(g), "* OK") {
			return res, fmt.Errorf("greeting %q", g)
		}
		_ = t.send("a1 CAPABILITY")
		st, untagged, err := t.imapTagged("a1")
		if err != nil {
			return res, err
		}
		for _, l := range append(untagged, g) {
			if strings.Contains(strings.ToUpper(l), "STARTTLS") {
				res.StartTLS = true
			}
		}
		if !res.StartTLS || !strings.HasPrefix(strings.ToUpper(st), "OK") {
			return res, errors.New("STARTTLS is not offered")
		}
		_ = t.send("a2 STARTTLS")
		if st, _, err = t.imapTagged("a2"); err != nil || !strings.HasPrefix(strings.ToUpper(st), "OK") {
			return res, fmt.Errorf("STARTTLS refused: %s %v", st, err)
		}
	}
	tc := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // verified below with details
	if err := tc.HandshakeContext(ctx); err != nil {
		return res, fmt.Errorf("TLS handshake: %w", err)
	}
	st := tc.ConnectionState()
	res.State = &st
	if mode == modeImplicit && port == 465 {
		t := newTextConn(tc)
		if code, lines, err := t.smtpReply(); err == nil {
			res.Banner = fmt.Sprintf("%d %s", code, strings.Join(lines, " / "))
		}
	} else if mode == modeImplicit {
		if l, err := newTextConn(tc).line(); err == nil {
			res.Banner = l
		}
	}
	_ = tc.Close()
	return res, nil
}

// certCheck turns a probe into a check: names, expiry, chain.
func (s *service) certCheck(ctx context.Context, host string, port int, mode, title string) Check {
	c := newCheck(fmt.Sprintf("tls-%d", port), "tls", title)
	c.Expected = "A certificate for " + host + " from a trusted CA, valid for more than 14 days"
	if mode != modeImplicit {
		c.Expected = "STARTTLS offered; " + c.Expected
	}
	p, err := s.probe(ctx, host, port, mode)
	if p != nil && p.Banner != "" {
		c.Found = append(c.Found, "banner: "+p.Banner)
	}
	if err != nil {
		if p != nil && mode != modeImplicit && !p.StartTLS && p.Banner != "" {
			c.set(Fail, "STARTTLS is not offered on port "+fmt.Sprint(port)+": clients would send passwords and mail in clear text.")
			c.Fix = "Make sure the listener has a TLS certificate configured (tls-mode files|acme)."
			return c
		}
		var ne net.Error
		if errors.Is(err, ErrOffline) || errors.As(err, &ne) && ne.Timeout() || isDialErr(err) {
			c.unknownErr(fmt.Sprintf("Cannot connect to %s:%d", host, port), err)
			c.Fix = "Check that port " + fmt.Sprint(port) + " is open in the firewall and published by the container."
			return c
		}
		c.set(Fail, errText(err))
		return c
	}
	if mode != modeImplicit {
		c.Found = append(c.Found, "STARTTLS offered")
	}
	st := p.State
	c.Found = append(c.Found, "protocol: "+tls.VersionName(st.Version))
	if len(st.PeerCertificates) == 0 {
		c.set(Fail, "The server sent no certificate.")
		return c
	}
	leaf := st.PeerCertificates[0]
	now := s.net.Now()
	days := int(leaf.NotAfter.Sub(now).Hours() / 24)
	c.Found = append(c.Found, "subject: "+leaf.Subject.CommonName, "names: "+strings.Join(leaf.DNSNames, ", "),
		"issuer: "+leaf.Issuer.CommonName, fmt.Sprintf("expires: %s (%d days)", leaf.NotAfter.UTC().Format(time.RFC3339), days))
	inter := x509.NewCertPool()
	for _, ic := range st.PeerCertificates[1:] {
		inter.AddCert(ic)
	}
	_, verr := leaf.Verify(x509.VerifyOptions{Roots: s.net.Roots, Intermediates: inter, CurrentTime: now})
	nameErr := leaf.VerifyHostname(host)
	switch {
	case now.After(leaf.NotAfter):
		c.set(Fail, "The certificate has expired.")
		c.Fix = "Renew the certificate (check the ACME log)."
	case nameErr != nil:
		c.set(Fail, "The certificate does not cover "+host+".")
		c.Fix = "Issue a certificate whose names include " + host + "."
	case verr != nil:
		c.set(Fail, "The certificate chain is not trusted: "+errText(verr))
		c.Fix = "Serve the full chain (leaf + intermediates) from a public CA."
	case days < 14:
		c.set(Warn, fmt.Sprintf("The certificate expires in %d days.", days))
		c.Fix = "Check why automatic renewal has not happened yet."
	default:
		c.Summary = fmt.Sprintf("Valid certificate for %s, %d days left.", host, days)
	}
	return c
}

func isDialErr(err error) bool {
	var oe *net.OpError
	return errors.As(err, &oe) && oe.Op == "dial"
}
