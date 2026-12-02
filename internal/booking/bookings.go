package booking

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// Statuses of a booking and who cancelled it.
const (
	statusConfirmed  = "confirmed"
	statusCancelled  = "cancelled"
	cancelByVisitor  = "visitor"
	cancelByOwner    = "owner"
	maxListBookings  = 1000
	retainBookings   = 90 * 24 * time.Hour // rows are deleted this long after the slot
	reminderBefore   = 24 * time.Hour
	reminderMinAhead = 26 * time.Hour // no reminder for a slot booked closer than this
)

var errAlreadyCancelled = errors.New("booking: already cancelled")

// Details is what the visitor typed: sealed to the owner's key as JSON.
type Details struct {
	Name  string `json:"name"`
	Email string `json:"email"`
	Note  string `json:"note"`
}

// bookingInfo is a booking with what the mails need of its page and owner.
type bookingInfo struct {
	id, pageID, userID int64
	uid                string
	start, end         time.Time
	status             string
	title, location    string
	slug, pageTZ       string
	email, lang, tz    string // the visitor's, "" once purged
	ownerEmail         string
	reminderDue        sql.NullInt64
}

const infoCols = `b.id, b.page_id, b.user_id, b.uid, b.start_at, b.end_at, b.status, p.title, p.location, p.slug, p.time_zone,
	COALESCE(b.email, ''), COALESCE(b.lang, ''), COALESCE(b.tz, ''), u.email, b.reminder_due`

const infoFrom = ` FROM booking_bookings b JOIN booking_pages p ON p.id = b.page_id JOIN users u ON u.id = b.user_id `

func scanInfo(sc interface{ Scan(...any) error }) (*bookingInfo, error) {
	var b bookingInfo
	var start, end int64
	err := sc.Scan(&b.id, &b.pageID, &b.userID, &b.uid, &start, &end, &b.status, &b.title, &b.location, &b.slug, &b.pageTZ,
		&b.email, &b.lang, &b.tz, &b.ownerEmail, &b.reminderDue)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	b.start, b.end = time.UnixMilli(start).UTC(), time.UnixMilli(end).UTC()
	if b.tz == "" {
		b.tz = b.pageTZ
	}
	if b.lang != langEN {
		b.lang = langDE
	}
	return &b, nil
}

func loadInfo(ctx context.Context, q queryer, where string, args ...any) (*bookingInfo, error) {
	return scanInfo(q.QueryRowContext(ctx, `SELECT `+infoCols+infoFrom+`WHERE `+where, args...))
}

// ownerLang is the account's language for its notices (web.language "en",
// else German).
func (s *service) ownerLang(ctx context.Context, userID int64) string {
	if m, err := s.st.UserSettings(ctx, userID); err == nil && m["web.language"] == langEN {
		return langEN
	}
	return langDE
}

func (s *service) manageURL() string { return s.a.Cfg.WebURL("/settings/booking") }

// ownerNotice prepares a notice for the owner's inbox, sealed to their key
// (outside any write transaction). The caller closes it.
func (s *service) ownerNotice(ctx context.Context, b *bookingInfo, subject, body string, ev event) (*store.Prepared, int64, error) {
	inbox, err := s.st.MailboxBySpecialUse(ctx, b.userID, store.SpecialInbox)
	if err != nil {
		return nil, 0, err
	}
	now := s.now()
	raw := mailMsg{to: b.ownerEmail, subject: subject, body: body, ics: ev.ics(now), method: map[bool]string{true: "CANCEL", false: "PUBLISH"}[ev.cancelled]}.
		render(s.noticeDomain(ctx), now)
	p, err := s.st.PrepareMessage(ctx, bytes.NewReader(raw))
	if err != nil {
		return nil, 0, err
	}
	sp, err := s.st.SealFor(ctx, p, b.userID)
	if err != nil {
		p.Close()
		return nil, 0, err
	}
	if sp != p {
		p.Close()
	}
	return sp, inbox.ID, nil
}

// visitorMessage prepares a mail to the visitor, or nil when there is none
// to send (address purged, no outbound mail, no system sender).
func (s *service) visitorMessage(ctx context.Context, b *bookingInfo, kind, cancelURL string, byOwner bool) (*store.Prepared, error) {
	if b.email == "" || !s.a.Outbound.Available() {
		return nil, nil
	}
	domain := s.senderDomain(ctx)
	if domain == "" {
		s.log.Info("booking: no system sender, visitor mail skipped", "kind", kind)
		return nil, nil
	}
	subject, body := visitorMail(kind, b.lang, b, cancelURL, byOwner)
	now := s.now()
	ev := event{uid: b.uid, start: b.start, end: b.end, summary: b.title, location: b.location, cancelled: kind == "cancel"}
	method := "PUBLISH"
	if ev.cancelled {
		method = "CANCEL"
	}
	raw := mailMsg{to: b.email, subject: subject, body: body, ics: ev.ics(now), method: method}.render(domain, now)
	return s.st.PrepareMessage(ctx, bytes.NewReader(raw))
}

// submitVisitor queues a visitor mail inside tx, charged to the owner's
// sending limits (KindSystem on their behalf, null sender: no bounces).
func (s *service) submitVisitor(ctx context.Context, tx *store.Tx, b *bookingInfo, p *store.Prepared) error {
	if p == nil {
		return nil
	}
	_, err := s.a.Outbound.SubmitTx(ctx, tx, submit.Submission{Kind: submit.KindSystem, UserID: b.userID, MailFrom: "",
		Rcpts: []string{b.email}, Message: p, Source: "booking"})
	return err
}

// cancel cancels a confirmed booking: the visitor's address is purged, the
// visitor gets the cancellation mail (while the address was there) and the
// owner a notice in their inbox with the calendar cancellation.
func (s *service) cancel(ctx context.Context, id int64, by string) error {
	b, err := loadInfo(ctx, s.st.Reader(), `b.id = ?`, id)
	if err != nil {
		return err
	}
	if b.status != statusConfirmed {
		return errAlreadyCancelled
	}
	byOwner := by == cancelByOwner
	vm, err := s.visitorMessage(ctx, b, "cancel", "", byOwner)
	if err != nil {
		return err
	}
	if vm != nil {
		defer vm.Close()
	}
	subject, body := ownerCancelled(s.ownerLang(ctx, b.userID), b, byOwner, s.manageURL())
	notice, inbox, err := s.ownerNotice(ctx, b, subject, body, event{uid: b.uid, start: b.start, end: b.end, summary: b.title,
		location: b.location, cancelled: true})
	if err != nil {
		return err
	}
	defer notice.Close()
	return s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE booking_bookings SET status = 'cancelled', cancelled_by = ?, cancelled_at = ?,
			email = NULL, lang = NULL, tz = NULL, reminder_due = NULL WHERE id = ? AND status = 'confirmed'`, by, tx.Now(), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errAlreadyCancelled
		}
		if _, err := tx.AppendMessage(ctx, store.AppendParams{MailboxID: inbox, Message: notice, IgnoreQuota: true}); err != nil {
			return err
		}
		if err := s.submitVisitor(ctx, tx, b, vm); err != nil {
			// The cancellation stands even when the owner's sending limit
			// is reached; the visitor then gets no mail.
			var le *submit.LimitError
			if !errors.As(err, &le) {
				return err
			}
			s.log.Warn("booking: cancellation mail over the sending limit", "user", b.userID, "booking", id)
		}
		return nil
	})
}

// ---------------------------------------------------------------- owner API

// BookingDTO is a booking for its owner. Details is the OpenPGP message
// (base64) with the visitor's name, address and note; the browser opens it.
type BookingDTO struct {
	ID          int64      `json:"id"`
	PageID      int64      `json:"pageId"`
	PageTitle   string     `json:"pageTitle"`
	TimeZone    string     `json:"timeZone"`
	Location    string     `json:"location"`
	UID         string     `json:"uid"`
	Start       time.Time  `json:"start"`
	End         time.Time  `json:"end"`
	Status      string     `json:"status"`
	Details     []byte     `json:"details"`
	AddedAt     *time.Time `json:"addedAt"`
	CancelledBy string     `json:"cancelledBy"`
	CancelledAt *time.Time `json:"cancelledAt"`
	CreatedAt   time.Time  `json:"createdAt"`
}

func (s *service) listBookings(w http.ResponseWriter, r *http.Request) error {
	u := userOf(r)
	q := `SELECT b.id, b.page_id, p.title, p.time_zone, p.location, b.uid, b.start_at, b.end_at, b.status, b.details,
		b.added_at, COALESCE(b.cancelled_by, ''), b.cancelled_at, b.created_at
		FROM booking_bookings b JOIN booking_pages p ON p.id = b.page_id WHERE b.user_id = ?`
	args := []any{u.ID}
	if v := r.URL.Query().Get("pageId"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return httpapi.BadRequest("bad_request", "pageId must be a number")
		}
		q += ` AND b.page_id = ?`
		args = append(args, id)
	}
	if r.URL.Query().Get("pending") == "1" {
		q += ` AND b.status = 'confirmed' AND b.added_at IS NULL AND b.end_at > ?`
		args = append(args, s.now().UnixMilli())
	}
	q += ` ORDER BY b.start_at, b.id LIMIT ?`
	args = append(args, maxListBookings)
	rows, err := s.st.Reader().QueryContext(r.Context(), q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []BookingDTO{}
	for rows.Next() {
		var d BookingDTO
		var start, end, created int64
		var added, cancelled sql.NullInt64
		if err := rows.Scan(&d.ID, &d.PageID, &d.PageTitle, &d.TimeZone, &d.Location, &d.UID, &start, &end, &d.Status, &d.Details,
			&added, &d.CancelledBy, &cancelled, &created); err != nil {
			return err
		}
		d.Start, d.End, d.CreatedAt = time.UnixMilli(start).UTC(), time.UnixMilli(end).UTC(), time.UnixMilli(created).UTC()
		d.AddedAt, d.CancelledAt = msPtr(added), msPtr(cancelled)
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

var errTooLate = httpapi.Conflict("too_late", "This appointment has already begun and can no longer be cancelled.")

func (s *service) ownerCancel(w http.ResponseWriter, r *http.Request) error {
	u := userOf(r)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	b, err := loadInfo(ctx, s.st.Reader(), `b.id = ? AND b.user_id = ?`, id, u.ID)
	if err != nil {
		return err
	}
	if b.status != statusConfirmed {
		return httpapi.Conflict("already_cancelled", "This booking is already cancelled.")
	}
	if !b.end.After(s.now()) {
		return errTooLate
	}
	if err := s.cancel(ctx, id, cancelByOwner); errors.Is(err, errAlreadyCancelled) {
		return httpapi.Conflict("already_cancelled", "This booking is already cancelled.")
	} else if err != nil {
		return err
	}
	s.audit(r, "booking.cancel", id, map[string]any{"pageId": b.pageID, "by": cancelByOwner})
	httpapi.NoContent(w)
	return nil
}

func (s *service) markAdded(w http.ResponseWriter, r *http.Request) error {
	u := userOf(r)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE booking_bookings SET added_at = COALESCE(added_at, ?) WHERE id = ? AND user_id = ?`,
			tx.Now(), id, u.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return store.ErrNotFound
		}
		return nil
	})
	if err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// sealDetails encrypts the visitor's input to the owner's active key.
func (s *service) sealDetails(ctx context.Context, userID int64, d Details) ([]byte, error) {
	pub, err := s.st.ActivePublicKey(ctx, userID)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	return pub.SealBytes(b)
}
