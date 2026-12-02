package outbound

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"strings"
	"time"

	"uplancemail/internal/config"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

var _ submit.TextScanner = (*Queue)(nil)

// NewTextScanner is ScanText without a running queue, for the admin CLI
// (booking pages made from the command line, cmd/uplancemail): the same
// stored spam settings and checks, nothing sent or recorded.
func NewTextScanner(st *store.Store, cfg *config.Config, log *slog.Logger) submit.TextScanner {
	return &Queue{st: st, spam: newSpamGuard(st, cfg, log)}
}

// ScanText scans text a user wants sent in system mail on their behalf (a
// booking page's title, location and description, internal/booking) with
// the outbound spam checks, as a one-recipient plain-text message of that
// user. refuse: the scan would reject or hold it, or found phishing or a
// blocklisted link. Nothing is recorded. With the spam check off nothing is
// refused.
func (q *Queue) ScanText(ctx context.Context, userID int64, subject, text string) (bool, []string, error) {
	set := q.spam.settings(ctx)
	if !set.Enabled || strings.TrimSpace(subject+text) == "" {
		return false, nil, nil
	}
	var b bytes.Buffer
	b.WriteString("From: <noreply@invalid.invalid>\r\nTo: <visitor@invalid.invalid>\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	qp := quotedprintable.NewWriter(&b)
	_, _ = qp.Write([]byte(strings.ReplaceAll(text, "\n", "\r\n")))
	_ = qp.Close()
	raw := b.Bytes()
	open := func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil }
	meta := mailmsg.ParseMeta(bytes.NewReader(raw))
	in := scanInput{Kind: submit.KindSystem, Meta: meta, Rcpts: 1, Size: int64(len(raw)), Open: open, Now: time.Now()}
	if userID > 0 {
		in.User, _ = q.st.UserByID(ctx, userID)
	}
	res := q.spam.scan(ctx, set, in)
	var reasons []string
	refuse := res.Verdict == verdictReject || res.Verdict == verdictHold
	for _, r := range res.Reasons {
		if r.Points <= 0 {
			continue
		}
		reasons = append(reasons, r.Reason)
		if strings.HasPrefix(r.Reason, "phish=") || strings.HasPrefix(r.Reason, "uribl=") || r.Reason == "url=text-mismatch" ||
			r.Reason == "url=userinfo" || r.Reason == "url=ip-address" || r.Reason == "from=brand-impersonation" {
			refuse = true
		}
	}
	return refuse, reasons, nil
}
