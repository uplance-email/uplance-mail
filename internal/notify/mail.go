package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"strings"
	"time"

	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

const digestDayKey = "notify.digest_day"

type pendingAlert struct {
	ID       int64
	Kind     string
	Severity string
	Title    string
	Body     string
	Link     string
	Count    int
	Created  time.Time
}

// flushMail sends pending alert mail as the settings allow: right away (one
// mail per alert while under MaxEmailsPerHour, then one summary when the
// next slot frees up) or once a day at DigestHour (UTC).
func (s *service) flushMail(ctx context.Context) error {
	s.mailMu.Lock()
	defer s.mailMu.Unlock()
	set := s.settings(ctx)
	now := s.now()
	digest := false
	if set.Digest == "daily" {
		today := now.UTC().Format("2006-01-02")
		if now.UTC().Hour() < set.DigestHour {
			return nil
		}
		if v, _, _ := s.st.GetSetting(ctx, digestDayKey); v == today {
			return nil
		}
		digest = true
		defer func() { _ = s.st.SetSetting(context.WithoutCancel(ctx), digestDayKey, today) }()
	} else {
		var sent int
		if err := s.st.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM notify_mail_log WHERE digest = 0 AND sent_at > ?`,
			now.Add(-time.Hour).UnixMilli()).Scan(&sent); err != nil {
			return err
		}
		if sent >= set.MaxEmailsPerHour {
			return nil
		}
	}
	pending, err := s.pendingAlerts(ctx)
	if err != nil || len(pending) == 0 {
		return err
	}
	to, err := s.mailRecipients(ctx, set)
	if err != nil {
		return err
	}
	// Mark first: a failure to queue must not turn into a mail storm.
	ids := make([]any, len(pending))
	for i, p := range pending {
		ids[i] = p.ID
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		q := `UPDATE notify_alerts SET mail_state = 'sent' WHERE id IN (?` + strings.Repeat(",?", len(ids)-1) + `)`
		if _, err := tx.ExecContext(ctx, q, ids...); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO notify_mail_log (sent_at, alerts, digest) VALUES (?, ?, ?)`, now.UnixMilli(), len(pending), digest)
		return err
	})
	if err != nil || len(to) == 0 {
		return err
	}
	subject, body := s.renderMail(pending, digest)
	var firstErr error
	for _, rcpt := range to {
		if err := s.sendMail(ctx, rcpt, subject, body); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("mail to %s: %w", rcpt, err)
		}
	}
	return firstErr
}

func (s *service) pendingAlerts(ctx context.Context) ([]pendingAlert, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id, kind, severity, title, body, link, count, created_at
		FROM notify_alerts WHERE mail_state = 'pending' ORDER BY id LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []pendingAlert
	for rows.Next() {
		var p pendingAlert
		var at int64
		if err := rows.Scan(&p.ID, &p.Kind, &p.Severity, &p.Title, &p.Body, &p.Link, &p.Count, &at); err != nil {
			return nil, err
		}
		p.Created = time.UnixMilli(at)
		out = append(out, p)
	}
	return out, rows.Err()
}

// mailRecipients is the configured list, else every active admin's address.
func (s *service) mailRecipients(ctx context.Context, set AdminSettings) ([]string, error) {
	if len(set.EmailTo) > 0 {
		return set.EmailTo, nil
	}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT email FROM users WHERE is_admin = 1 AND status = 'active' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *service) baseURL() string {
	return strings.TrimRight(s.a.Cfg.PublicURL, "/")
}

func (s *service) renderMail(ps []pendingAlert, digest bool) (subject, body string) {
	var b strings.Builder
	base := s.baseURL()
	switch {
	case digest:
		subject = fmt.Sprintf("[Uplance Mail] Daily digest: %d alert%s", len(ps), plural(len(ps)))
		b.WriteString("Alerts since the last digest:\n\n")
	case len(ps) == 1:
		subject = fmt.Sprintf("[Uplance Mail] %s%s", sevPrefix(ps[0].Severity), ps[0].Title)
	default:
		subject = fmt.Sprintf("[Uplance Mail] %d alerts", len(ps))
		b.WriteString("Several alerts were held back by the hourly mail limit:\n\n")
	}
	for _, p := range ps {
		fmt.Fprintf(&b, "%s%s\n", sevPrefix(p.Severity), p.Title)
		fmt.Fprintf(&b, "%s UTC", p.Created.UTC().Format("2006-01-02 15:04"))
		if p.Count > 1 {
			fmt.Fprintf(&b, ", %d times", p.Count)
		}
		b.WriteString("\n")
		if p.Body != "" {
			b.WriteString(p.Body + "\n")
		}
		if p.Link != "" && base != "" {
			b.WriteString(base + p.Link + "\n")
		}
		b.WriteString("\n")
	}
	if base != "" {
		b.WriteString("All notifications: " + base + "/admin/notifications\n")
		b.WriteString("Change what is mailed: " + base + "/admin/notifications/settings\n")
	}
	return subject, b.String()
}

func sevPrefix(sev string) string {
	switch sev {
	case Critical:
		return "CRITICAL: "
	case Warning:
		return "Warning: "
	}
	return ""
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// senderDomain is the platform domain of the web app's host (uplance.email),
// else the first verified platform domain, else the hostname
// (store.SystemSenderDomain).
func (s *service) senderDomain(ctx context.Context) string {
	if name := s.st.SystemSenderDomain(ctx, s.a.Cfg.PublicURLHost()); name != "" {
		return name
	}
	return strings.TrimSuffix(s.a.Cfg.Hostname, ".")
}

// sendMail queues one plain-text system message.
func (s *service) sendMail(ctx context.Context, to, subject, body string) error {
	from := "noreply@" + s.senderDomain(ctx)
	var rnd [12]byte
	_, _ = rand.Read(rnd[:])
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s <%s>\r\n", mime.QEncoding.Encode("utf-8", "Uplance Mail"), from)
	fmt.Fprintf(&b, "To: <%s>\r\n", to)
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subject))
	fmt.Fprintf(&b, "Date: %s\r\n", s.now().UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", hex.EncodeToString(rnd[:]), s.a.Cfg.Hostname)
	b.WriteString("Auto-Submitted: auto-generated\r\nX-Auto-Response-Suppress: All\r\nMIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	qp := quotedprintable.NewWriter(&b)
	_, _ = qp.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n")))
	_ = qp.Close()
	p, err := s.st.PrepareMessage(ctx, &b)
	if err != nil {
		return err
	}
	defer p.Close()
	_, err = s.a.Outbound.Submit(ctx, submit.Submission{Kind: submit.KindSystem, MailFrom: from, Rcpts: []string{to},
		Message: p, Source: "notify"})
	return err
}
