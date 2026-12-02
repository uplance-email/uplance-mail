package notify

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// runChecks raises alerts for conditions this module watches itself. A
// condition that persists alerts again once per dedupe window.
func (s *service) runChecks(ctx context.Context) {
	set := s.settings(ctx)
	var als []Alert
	if al := s.checkQueue(ctx, set); al != nil {
		als = append(als, *al)
	}
	if al := s.checkDisk(set); al != nil {
		als = append(als, *al)
	}
	if al := s.checkCert(set); al != nil {
		als = append(als, *al)
	}
	if al := s.checkClamd(ctx); al != nil {
		als = append(als, *al)
	}
	for _, al := range als {
		if _, err := s.raise(ctx, al); err != nil && ctx.Err() == nil {
			s.log.Warn("cannot record alert", "kind", al.Kind, "err", err)
		}
	}
}

func (s *service) checkQueue(ctx context.Context, set AdminSettings) *Alert {
	var n int64
	var oldest *int64
	err := s.st.Reader().QueryRowContext(ctx, `SELECT COUNT(DISTINCT r.message_id), MIN(m.created_at)
		FROM outbound_rcpts r JOIN outbound_messages m ON m.id = r.message_id WHERE r.status = 'queued'`).Scan(&n, &oldest)
	if err != nil || n == 0 || oldest == nil {
		return nil // no outbound module linked, or an empty queue
	}
	age := s.now().Sub(time.UnixMilli(*oldest))
	maxAge := time.Duration(set.QueueMaxAgeMinutes) * time.Minute
	if n < int64(set.QueueMaxMessages) && age < maxAge {
		return nil
	}
	// The dedupe identity ignores the exact numbers, so a growing queue
	// does not alert on every check.
	return &Alert{Kind: KindQueueBacklog, Link: "/admin/queue", DedupeOn: KindQueueBacklog,
		Title: fmt.Sprintf("%d messages waiting in the outbound queue", n),
		Body:  fmt.Sprintf("The oldest has waited %s (limits: %d messages, %d minutes).", age.Round(time.Minute), set.QueueMaxMessages, set.QueueMaxAgeMinutes)}
}

func (s *service) checkDisk(set AdminSettings) *Alert {
	f := diskFree
	if s.hooks.diskFree != nil {
		f = s.hooks.diskFree
	}
	free, total, err := f(s.a.Cfg.DataDir)
	if err != nil || total <= 0 {
		return nil
	}
	pct := float64(free) * 100 / float64(total)
	if pct >= float64(set.DiskMinFreePercent) {
		return nil
	}
	return &Alert{Kind: KindDiskLow, Link: "/admin/diagnostics", DedupeOn: KindDiskLow,
		Title: fmt.Sprintf("Only %.1f%% disk space left", pct),
		Body:  fmt.Sprintf("%s free of %s on the file system holding %s.", gib(free), gib(total), s.a.Cfg.DataDir)}
}

func gib(n int64) string { return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30)) }

func (s *service) checkCert(set AdminSettings) *Alert {
	var notAfter time.Time
	var err error
	if s.hooks.certNotAf != nil {
		notAfter, err = s.hooks.certNotAf()
	} else {
		notAfter, err = s.certNotAfter()
	}
	if err != nil || notAfter.IsZero() {
		return nil
	}
	left := notAfter.Sub(s.now())
	if left >= time.Duration(set.CertMinDays)*24*time.Hour {
		return nil
	}
	title := fmt.Sprintf("TLS certificate expires in %d days", int(left.Hours()/24))
	if left <= 0 {
		title = "TLS certificate has expired"
	}
	return &Alert{Kind: KindCertExpiring, Link: "/admin/diagnostics", DedupeOn: KindCertExpiring + "|" + notAfter.UTC().Format(time.RFC3339),
		Title: title, Body: fmt.Sprintf("The certificate for %s is valid until %s UTC.", s.a.Cfg.Hostname, notAfter.UTC().Format("2006-01-02 15:04"))}
}

// certNotAfter reads the certificate the mail listeners present.
func (s *service) certNotAfter() (time.Time, error) {
	if s.a.TLS == nil {
		return time.Time{}, errors.New("no TLS provider")
	}
	cfg := s.a.TLS.TLSConfig()
	if cfg == nil {
		return time.Time{}, errors.New("no TLS config")
	}
	var cert *tls.Certificate
	if cfg.GetCertificate != nil {
		c, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: strings.TrimSuffix(s.a.Cfg.Hostname, ".")})
		if err != nil {
			return time.Time{}, err
		}
		cert = c
	} else if len(cfg.Certificates) > 0 {
		cert = &cfg.Certificates[0]
	}
	if cert == nil || len(cert.Certificate) == 0 {
		return time.Time{}, errors.New("no certificate")
	}
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return time.Time{}, err
		}
	}
	return leaf.NotAfter, nil
}

// clamdAddr is the inbound module's clamd address (settings, else env).
func (s *service) clamdAddr(ctx context.Context) string {
	if v, ok, _ := s.st.GetSetting(ctx, "inbound.settings"); ok {
		var x struct {
			ClamdAddr *string `json:"clamdAddr"`
		}
		if json.Unmarshal([]byte(v), &x) == nil && x.ClamdAddr != nil {
			return strings.TrimSpace(*x.ClamdAddr)
		}
	}
	return strings.TrimSpace(s.a.Cfg.Getenv("UPLANCEMAIL_INBOUND_CLAMD_ADDR"))
}

func (s *service) checkClamd(ctx context.Context) *Alert {
	addr := s.clamdAddr(ctx)
	if addr == "" {
		return nil // not configured: diagnostics reports that, it is not an outage
	}
	ping := s.hooks.clamd
	if ping == nil {
		if s.a.Cfg.Offline() {
			return nil
		}
		ping = clamdPing
	}
	// One retry: clamd briefly refuses connections while reloading signatures.
	err := ping(ctx, addr)
	if err != nil && s.hooks.clamd == nil {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(5 * time.Second):
		}
		err = ping(ctx, addr)
	}
	if err == nil {
		return nil
	}
	return &Alert{Kind: KindClamavDown, Link: "/admin/diagnostics", DedupeOn: KindClamavDown,
		Title: "Virus scanner (clamd) is unreachable",
		Body:  fmt.Sprintf("clamd at %s: %v. Mail is accepted unscanned until it is back.", addr, err)}
}

func clamdPing(ctx context.Context, addr string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write([]byte("zPING\x00")); err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(conn, 64))
	if err != nil && len(b) == 0 {
		return err
	}
	if got := strings.TrimRight(string(b), "\x00\r\n "); got != "PONG" {
		return fmt.Errorf("answered %q to PING", got)
	}
	return nil
}
