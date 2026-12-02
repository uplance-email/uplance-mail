package support_test

import (
	"context"
	"testing"
	"time"

	"uplancemail/internal/store"
	"uplancemail/internal/support"
)

func TestTicketRetention(t *testing.T) {
	f := setup(t)
	st, ctx := f.env.App.Store, context.Background()
	now := time.Now()
	day := 24 * time.Hour
	add := func(subject, status string, age time.Duration) {
		t.Helper()
		at := now.Add(-age).UnixMilli()
		err := st.Write(ctx, func(tx *store.Tx) error {
			res, err := tx.ExecContext(ctx, `INSERT INTO support_tickets (token, subject, status, requester_email, support_address, source, created_at, updated_at)
				VALUES ('t', ?, ?, 'x@remote.test', 'support@uplance.test', 'mail', ?, ?)`, subject, status, at, at)
			if err != nil {
				return err
			}
			id, _ := res.LastInsertId()
			_, err = tx.ExecContext(ctx, `INSERT INTO support_messages (ticket_id, kind, body_text, created_at) VALUES (?, 'customer', 'hi', ?)`, id, at)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	add("spam-old", "spam", 31*day)
	add("spam-new", "spam", 29*day)
	add("solved-old", "solved", 366*day)
	add("solved-new", "solved", 200*day)
	add("open-idle", "open", 731*day)
	add("waiting-recent", "waiting", 400*day)
	n, err := support.Purge(now)
	if err != nil || n != 3 {
		t.Fatalf("purge: %d tickets, %v; want 3", n, err)
	}
	rows, err := st.Reader().QueryContext(ctx, `SELECT subject FROM support_tickets ORDER BY subject`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var left []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		left = append(left, s)
	}
	want := []string{"solved-new", "spam-new", "waiting-recent"}
	if len(left) != len(want) || left[0] != want[0] || left[1] != want[1] || left[2] != want[2] {
		t.Fatalf("left %v, want %v", left, want)
	}
	var orphans int
	_ = st.Reader().QueryRow(`SELECT COUNT(*) FROM support_messages WHERE ticket_id NOT IN (SELECT id FROM support_tickets)`).Scan(&orphans)
	if orphans != 0 {
		t.Fatalf("%d messages outlived their ticket", orphans)
	}
}
