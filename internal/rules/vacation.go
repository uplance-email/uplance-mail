package rules

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"uplancemail/internal/delivery"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// maxVacationRepliesPerDay caps the auto-replies one user's vacation can
// send in 24 hours, whatever the number of distinct senders.
const maxVacationRepliesPerDay = 50

// orgDomain is the organizational domain (public suffix + 1).
func orgDomain(d string) string {
	d = strings.TrimSuffix(strings.ToLower(d), ".")
	if o, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
		return o
	}
	return d
}

// senderAligned reports whether the message is authenticated (SPF or DMARC
// pass) and its envelope sender is in the same organizational domain as its
// one header From address. Auto-replies go to the envelope sender, so
// without this anyone could aim our (signed) reply at a forged victim.
func senderAligned(in delivery.RuleInput, v *messageView) bool {
	if !in.Auth.Passed() {
		return false
	}
	from := v.meta().From
	if len(from) != 1 {
		return false
	}
	_, envDomain, err1 := store.SplitAddress(in.MailFrom)
	_, hdrDomain, err2 := store.SplitAddress(from[0].Email)
	return err1 == nil && err2 == nil && orgDomain(envDomain) == orgDomain(hdrDomain)
}

// Local parts that belong to robots, never people (RFC 3834 5, RFC 5230 4.6).
var robotLocals = []string{"noreply", "no-reply", "no_reply", "donotreply", "do-not-reply", "do_not_reply",
	"mailer-daemon", "postmaster", "bounce", "bounces", "listserv", "majordomo", "list", "notifications", "notification"}

// isRobotSender reports addresses that must never get an auto-reply.
func isRobotSender(addr string) bool {
	local, _, err := store.SplitAddress(addr)
	if err != nil {
		return true
	}
	for _, r := range robotLocals {
		if local == r || strings.HasPrefix(local, r+"+") || strings.HasPrefix(local, r+"-") || strings.HasPrefix(local, r+".") {
			return true
		}
	}
	return strings.HasPrefix(local, "owner-") || strings.HasSuffix(local, "-request") || strings.HasSuffix(local, "-bounces") ||
		strings.HasSuffix(local, "-owner") || strings.Contains(local, "noreply") || strings.Contains(local, "no-reply")
}

// vacationEligible applies the auto-reply rules that do not need state.
func vacationEligible(in delivery.RuleInput, v *messageView) bool {
	if in.MailFrom == "" || isRobotSender(in.MailFrom) || !senderAligned(in, v) {
		return false
	}
	if store.UTF8LocalPart(in.MailFrom) {
		return false // internationalized sender: outbound cannot reply to it yet (no SMTPUTF8)
	}
	own := ownAddresses(in)
	if own[baseAddress(in.MailFrom)] {
		return false // our own mail (or our own auto-reply) coming back
	}
	h := v.header()
	if as := strings.ToLower(strings.TrimSpace(h.Get("Auto-Submitted"))); as != "" && !strings.HasPrefix(as, "no") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(h.Get("Precedence"))) {
	case "bulk", "list", "junk", "auto_reply":
		return false
	}
	for _, k := range []string{"List-Id", "List-Unsubscribe", "List-Post", "List-Help", "X-Mailing-List", "Mailing-List", "X-Autoreply", "X-Autorespond", "Feedback-Id"} {
		if h.Has(k) {
			return false
		}
	}
	if s := strings.ToLower(h.Get("X-Auto-Response-Suppress")); strings.Contains(s, "all") || strings.Contains(s, "oof") || strings.Contains(s, "autoreply") {
		return false
	}
	// Only mail addressed to the user directly (not Bcc / list expansion).
	m := v.meta()
	for _, l := range [][]mailmsg.Address{m.To, m.Cc} {
		for _, a := range l {
			if own[baseAddress(a.Email)] {
				return true
			}
		}
	}
	return false
}

func ownAddresses(in delivery.RuleInput) map[string]bool {
	own := map[string]bool{baseAddress(in.Rcpt): true, baseAddress(in.User.Email): true}
	for _, r := range in.Rcpts {
		own[baseAddress(r)] = true
	}
	return own
}

// baseAddress lowercases and drops a +tag.
func baseAddress(a string) string {
	l, d, err := store.SplitAddress(a)
	if err != nil {
		return strings.ToLower(a)
	}
	if i := strings.IndexByte(l, '+'); i > 0 {
		l = l[:i]
	}
	return l + "@" + d
}

// sendVacation queues an auto-reply to sender unless one was sent within the
// user's interval (editing the vacation text does not reset that) or the
// user's daily cap is reached. It never fails the delivery: problems are
// logged and the reply is skipped.
func (e *engine) sendVacation(ctx context.Context, tx *store.Tx, in delivery.RuleInput, vac *store.Vacation, sender string) error {
	now := e.now()
	var last int64
	err := tx.QueryRowContext(ctx, `SELECT replied_at FROM rules_vacation_log WHERE user_id = ? AND sender = ?`, in.User.ID, sender).Scan(&last)
	if err != nil && !isNoRows(err) {
		return err
	}
	if err == nil && last > now.AddDate(0, 0, -max(vac.IntervalDays, 1)).UnixMilli() {
		return nil
	}
	bucket := fmt.Sprintf("rules:vacation:%d", in.User.ID)
	n, err := tx.CountRateEvents(ctx, bucket, now.Add(-24*time.Hour))
	if err != nil {
		return err
	}
	if n >= maxVacationRepliesPerDay {
		e.log.Info("vacation reply cap reached", "user", in.User.ID)
		return nil
	}
	raw, err := buildVacationReply(in, vac, sender, e.hostname, now)
	if err != nil {
		e.log.Warn("building vacation reply", "user", in.User.ID, "err", err)
		return nil
	}
	p, err := e.st.PrepareMessage(ctx, bytes.NewReader(raw))
	if err != nil {
		e.log.Warn("staging vacation reply", "user", in.User.ID, "err", err)
		return nil
	}
	defer p.Close()
	_, err = e.out.SubmitTx(ctx, tx, submit.Submission{Kind: submit.KindSystem, UserID: in.User.ID, MailFrom: "",
		Rcpts: []string{sender}, Message: p, Source: "vacation", OriginAuth: in.Auth, BillTo: in.User.ID})
	if err != nil {
		if !errors.Is(err, submit.ErrUnavailable) {
			e.log.Warn("queueing vacation reply", "user", in.User.ID, "err", err)
		}
		return nil
	}
	if err := tx.RecordRateEvents(ctx, bucket, 1); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO rules_vacation_log (user_id, sender, replied_at) VALUES (?, ?, ?)
		ON CONFLICT (user_id, sender) DO UPDATE SET replied_at = excluded.replied_at`, in.User.ID, sender, now.UnixMilli())
	return err
}

// buildVacationReply renders the RFC 3834 auto-reply.
func buildVacationReply(in delivery.RuleInput, vac *store.Vacation, to, hostname string, now time.Time) ([]byte, error) {
	from := in.Rcpt
	if _, _, err := store.SplitAddress(from); err != nil {
		from = in.User.Email
	}
	meta := in.Message.Meta
	if meta == nil {
		meta = &mailmsg.Meta{}
	}
	subject := strings.TrimSpace(vac.Subject)
	if subject == "" {
		orig := strings.Join(strings.Fields(meta.Subject), " ")
		subject = "Auto: " + orig
		if orig == "" {
			subject = "Automatic reply"
		}
	}
	text := vac.BodyText
	if strings.TrimSpace(text) == "" && vac.BodyHTML != "" {
		text = mailmsg.HTMLToText(vac.BodyHTML)
	}
	var idb [12]byte
	rand.Read(idb[:])
	if hostname == "" {
		hostname = "localhost"
	}

	var b bytes.Buffer
	hdr := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	hdr("From", (&mail.Address{Name: in.User.DisplayName, Address: from}).String())
	hdr("To", (&mail.Address{Address: to}).String())
	hdr("Subject", mime.QEncoding.Encode("utf-8", subject))
	hdr("Date", now.Format(time.RFC1123Z))
	hdr("Message-ID", "<"+hex.EncodeToString(idb[:])+".vacation@"+hostname+">")
	if meta.MessageID != "" && !strings.ContainsAny(meta.MessageID, "<>\r\n") {
		hdr("In-Reply-To", "<"+meta.MessageID+">")
		refs := []string{}
		for _, r := range meta.References {
			if !strings.ContainsAny(r, "<>\r\n ") && r != meta.MessageID {
				refs = append(refs, "<"+r+">")
			}
		}
		if len(refs) > 10 {
			refs = refs[len(refs)-10:]
		}
		refs = append(refs, "<"+meta.MessageID+">")
		hdr("References", strings.Join(refs, "\r\n "))
	}
	hdr("Auto-Submitted", "auto-replied (vacation)")
	hdr("X-Auto-Response-Suppress", "All")
	hdr("MIME-Version", "1.0")
	part := func(ctype, body string) {
		fmt.Fprintf(&b, "Content-Type: %s; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", ctype)
		w := quotedprintable.NewWriter(&b)
		w.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")))
		w.Close()
		b.WriteString("\r\n")
	}
	if strings.TrimSpace(vac.BodyHTML) == "" {
		part("text/plain", text)
		return b.Bytes(), nil
	}
	boundary := "=_vacation_" + hex.EncodeToString(idb[:6])
	fmt.Fprintf(&b, "Content-Type: multipart/alternative; boundary=\"%s\"\r\n\r\n", boundary)
	fmt.Fprintf(&b, "--%s\r\n", boundary)
	part("text/plain", text)
	fmt.Fprintf(&b, "--%s\r\n", boundary)
	part("text/html", vac.BodyHTML)
	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	return b.Bytes(), nil
}
