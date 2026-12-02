package outbound

import (
	"context"
	"regexp"
	"strings"

	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// maskBookingRcpts masks the recipients of a booking mail (submit.
// IsBookingSource) that are done: failed by a spam reject, an
// administrator's reject or held mail expiring (failQueued). Delivered and
// bounced recipients are masked as they are recorded (record).
func maskBookingRcpts(ctx context.Context, tx *store.Tx, queueID int64) error {
	var source string
	if err := tx.QueryRowContext(ctx, `SELECT kind || ':' || source FROM outbound_messages WHERE id = ?`, queueID).Scan(&source); err != nil {
		return nil // gone: nothing to mask
	}
	kind, src, _ := strings.Cut(source, ":")
	if kind != string(submit.KindSystem) || !submit.IsBookingSource(src) {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, rcpt, last_error FROM outbound_rcpts WHERE message_id = ? AND status != 'queued'`, queueID)
	if err != nil {
		return err
	}
	type row struct {
		id         int64
		rcpt, diag string
	}
	var list []row
	for rows.Next() {
		var r row
		if rows.Scan(&r.id, &r.rcpt, &r.diag) == nil && !strings.HasPrefix(r.rcpt, "…@") {
			list = append(list, r)
		}
	}
	rows.Close()
	for _, r := range list {
		if _, err := tx.ExecContext(ctx, `UPDATE outbound_rcpts SET rcpt = ?, last_error = ? WHERE id = ?`,
			store.MaskRecipient(r.rcpt), maskAddress(r.diag, r.rcpt), r.id); err != nil {
			return err
		}
	}
	return nil
}

// maskAddress replaces the address in a text (a remote server's
// diagnostic) by its masked form, ignoring case; a local part of four or
// more characters is replaced on its own too ("user grace.hopper unknown").
func maskAddress(text, addr string) string {
	if text == "" || addr == "" {
		return text
	}
	masked := store.MaskRecipient(addr)
	text = regexp.MustCompile(`(?i)`+regexp.QuoteMeta(addr)).ReplaceAllString(text, masked)
	if at := strings.LastIndexByte(addr, '@'); at >= 4 {
		text = regexp.MustCompile(`(?i)`+regexp.QuoteMeta(addr[:at])).ReplaceAllString(text, "…")
	}
	return text
}
