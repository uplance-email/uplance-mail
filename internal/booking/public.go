package booking

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// Limits of the booking form. The public page mirrors them in
// web/src/features/booking/types.ts (BOOK_LIMITS).
const (
	MaxName     = 120  // runes
	MaxEmail    = 254  // bytes
	MaxNote     = 1000 // runes
	maxSlotSpan = 42 * 24 * time.Hour
)

// PublicPage is GET /api/public/booking/{slug}. The location is not shown
// before booking (a video link stays with the people who booked).
type PublicPage struct {
	Slug           string `json:"slug"`
	Title          string `json:"title"`
	Description    string `json:"description"`
	DurationMin    int    `json:"durationMin"`
	TimeZone       string `json:"timeZone"`
	HorizonDays    int    `json:"horizonDays"`
	HasLocation    bool   `json:"hasLocation"`
	Open           bool   `json:"open"` // takes bookings now
	CaptchaSiteKey string `json:"captchaSiteKey"`
	CaptchaURL     string `json:"captchaUrl,omitempty"` // the captcha origin's page to frame
	// ReportAddress is where visitors report an abusive page ("" = none).
	ReportAddress string `json:"reportAddress"`
	// HoldMinutes: an unconfirmed request keeps its slot this long.
	HoldMinutes int `json:"holdMinutes"`
}

// publicPageBySlug is the page if its owner is active.
func (s *service) publicPageBySlug(ctx context.Context, q queryer, slug string) (*page, *store.User, error) {
	slug = strings.ToLower(strings.TrimSpace(slug))
	if len(slug) > 40 || !slugRe.MatchString(slug) {
		return nil, nil, store.ErrNotFound
	}
	p, err := scanPage(q.QueryRowContext(ctx, `SELECT `+pageCols+` FROM booking_pages WHERE slug = ?`, slug))
	if err != nil {
		return nil, nil, err
	}
	u, err := s.st.UserByID(ctx, p.UserID)
	if err != nil {
		return nil, nil, err
	}
	if u.Status != store.UserActive {
		return nil, nil, store.ErrNotFound
	}
	return p, u, nil
}

// open reports whether the page takes bookings: not paused, within its
// owner's plan, and the human check is available.
func (s *service) open(ctx context.Context, q queryer, p *page, u *store.User) (bool, error) {
	if p.Paused || s.human.Closed {
		return false, nil
	}
	if paused, err := bouncePaused(ctx, q, u.ID); err != nil || paused {
		return false, err
	}
	over, err := overLimit(ctx, s.st, q, p)
	return !over, err
}

func (s *service) reportAddress(ctx context.Context) string {
	if d := s.senderDomain(ctx); d != "" {
		return "abuse@" + d
	}
	return ""
}

func (s *service) publicPage(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.takeClient(r, "read", publicLimit); err != nil {
		return err
	}
	ctx := r.Context()
	p, u, err := s.publicPageBySlug(ctx, s.st.Reader(), r.PathValue("slug"))
	if err != nil {
		return err
	}
	open, err := s.open(ctx, s.st.Reader(), p, u)
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.JSON(w, http.StatusOK, PublicPage{Slug: p.Slug, Title: p.Title, Description: p.Description, DurationMin: p.DurationMin,
		TimeZone: p.TimeZone, HorizonDays: p.HorizonDays, HasLocation: p.Location != "", Open: open, CaptchaSiteKey: s.human.SiteKey,
		CaptchaURL: s.human.FrameURL, ReportAddress: s.reportAddress(ctx), HoldMinutes: int(holdFor / time.Minute)})
	return nil
}

// activeSQL selects the bookings that occupy their slot: confirmed ones and
// requests whose hold has not run out.
const activeSQL = `(status = 'confirmed' OR (status = 'held' AND hold_until > ?))`

// conflictsFor loads what blocks slots of p in [from, to): the uploaded busy
// times and the owner's bookings on other pages (busy), and this page's
// bookings (booked; they also count against the daily cap), confirmed or
// held, without the booking except (0 = none). A day is added on each side
// for buffers and local days.
func conflictsFor(ctx context.Context, q queryer, p *page, from, to, now time.Time, except int64) (busy, booked []Interval, err error) {
	lo, hi := from.Add(-48*time.Hour).UnixMilli(), to.Add(48*time.Hour).UnixMilli()
	read := func(query string, args ...any) ([]Interval, error) {
		rows, err := q.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []Interval
		for rows.Next() {
			var a, b int64
			if err := rows.Scan(&a, &b); err != nil {
				return nil, err
			}
			out = append(out, Interval{time.UnixMilli(a), time.UnixMilli(b)})
		}
		return out, rows.Err()
	}
	if p.FreeBusy {
		if busy, err = read(`SELECT start_at, end_at FROM booking_busy WHERE page_id = ? AND end_at > ? AND start_at < ?`, p.ID, lo, hi); err != nil {
			return nil, nil, err
		}
	}
	n := now.UnixMilli()
	other, err := read(`SELECT start_at, end_at FROM booking_bookings WHERE user_id = ? AND page_id != ? AND `+activeSQL+`
		AND end_at > ? AND start_at < ?`, p.UserID, p.ID, n, lo, hi)
	if err != nil {
		return nil, nil, err
	}
	booked, err = read(`SELECT start_at, end_at FROM booking_bookings WHERE page_id = ? AND id != ? AND `+activeSQL+`
		AND end_at > ? AND start_at < ?`, p.ID, except, n, lo, hi)
	return append(busy, other...), booked, err
}

func (s *service) publicSlots(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.takeClient(r, "read", publicLimit); err != nil {
		return err
	}
	ctx := r.Context()
	p, u, err := s.publicPageBySlug(ctx, s.st.Reader(), r.PathValue("slug"))
	if err != nil {
		return err
	}
	now := s.now()
	from, to := now, now.Add(7*24*time.Hour)
	q := r.URL.Query()
	if v := q.Get("from"); v != "" {
		if from, err = time.Parse(time.RFC3339, v); err != nil {
			return httpapi.BadRequest("bad_request", "from must be an RFC 3339 time")
		}
	}
	if v := q.Get("to"); v != "" {
		if to, err = time.Parse(time.RFC3339, v); err != nil {
			return httpapi.BadRequest("bad_request", "to must be an RFC 3339 time")
		}
	}
	if !from.Before(to) || to.Sub(from) > maxSlotSpan {
		return httpapi.BadRequest("bad_range", "The range must be positive and at most 42 days.")
	}
	slots := []time.Time{}
	open, err := s.open(ctx, s.st.Reader(), p, u)
	if err != nil {
		return err
	}
	if open {
		busy, booked, err := conflictsFor(ctx, s.st.Reader(), p, from, to, now, 0)
		if err != nil {
			return err
		}
		for _, t := range Slots(p.rules(), now, from, to, busy, booked) {
			slots = append(slots, t.UTC())
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.JSON(w, http.StatusOK, map[string]any{"slots": slots, "durationMin": p.DurationMin})
	return nil
}

// BookInput is the body of POST /api/public/booking/{slug}/book. Website is
// a honeypot the form hides from people.
type BookInput struct {
	Start        time.Time `json:"start"`
	Name         string    `json:"name"`
	Email        string    `json:"email"`
	Note         string    `json:"note"`
	TimeZone     string    `json:"timeZone"` // the visitor's, for the times in their mails
	Lang         string    `json:"lang"`     // de | en
	CaptchaToken string    `json:"captchaToken"`
	Website      string    `json:"website"`
}

// HeldDTO answers a booking request: the slot is held until the visitor
// confirms with the link we mailed.
type HeldDTO struct {
	Held        bool      `json:"held"`
	Start       time.Time `json:"start"`
	End         time.Time `json:"end"`
	DurationMin int       `json:"durationMin"`
	HoldUntil   time.Time `json:"holdUntil"`
}

func (in *BookInput) normalize(pageTZ string) map[string]string {
	f := map[string]string{}
	in.Name = cleanText(in.Name, false)
	switch {
	case in.Name == "":
		f["name"] = "required"
	case utf8.RuneCountInString(in.Name) > MaxName:
		f["name"] = "too_long"
	}
	in.Email = strings.TrimSpace(in.Email)
	switch {
	case in.Email == "":
		f["email"] = "required"
	case !validEmail(in.Email):
		f["email"] = "invalid"
	}
	in.Note = cleanText(in.Note, true)
	if utf8.RuneCountInString(in.Note) > MaxNote {
		f["note"] = "too_long"
	}
	if in.Start.IsZero() {
		f["start"] = "required"
	}
	in.TimeZone = strings.TrimSpace(in.TimeZone)
	if in.TimeZone == "" || in.TimeZone == "Local" || len(in.TimeZone) > 64 {
		in.TimeZone = pageTZ
	} else if _, err := time.LoadLocation(in.TimeZone); err != nil {
		in.TimeZone = pageTZ
	}
	if in.Lang != langEN {
		in.Lang = langDE
	}
	if len(f) == 0 {
		return nil
	}
	return f
}

// validEmail accepts a plain address for a booking: ASCII local part (the
// booking pages take no internationalized addresses), no spaces, quotes or
// brackets.
func validEmail(a string) bool {
	if len(a) > MaxEmail || strings.ContainsAny(a, "<>\"(),;:[]\\") || strings.Count(a, "@") != 1 {
		return false
	}
	for _, c := range a {
		if unicode.IsSpace(c) || unicode.IsControl(c) {
			return false
		}
	}
	local, domain, err := store.SplitAddress(a)
	if err != nil || local == "" || !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return false
	}
	for _, c := range local {
		if c > unicode.MaxASCII {
			return false
		}
	}
	return true
}

var (
	errSlotTaken   = httpapi.Conflict("slot_taken", "This time is no longer free. Please choose another one.")
	errClosed      = httpapi.Conflict("closed", "This page is not taking bookings right now.")
	errExpired     = &httpapi.Error{Status: http.StatusGone, Code: "expired", Message: "This request has expired. Please book again."}
	errOptedOut    = httpapi.Conflict("opted_out", "This address asked for no booking mail. Use the link in an earlier booking mail to allow it again.")
	errUnavailable = &httpapi.Error{Status: http.StatusServiceUnavailable, Code: "booking_unavailable", Message: "This page cannot take bookings right now. Please try again later."}
)

func rateLimited(window time.Duration) error { return &auth.RateLimitedError{RetryAfter: window} }

// book is POST /api/public/booking/{slug}/book: it holds the slot for
// holdFor and mails the visitor a confirm link (double opt-in). Nothing
// reaches the owner, and no mail with the page's text goes out, before
// the visitor confirms.
//
// Limits (every request counts, confirmed or not): per client network, per
// owner and in all (memory), per recipient address (stored as an HMAC). An
// address that opted out gets the same answer and no mail.
func (s *service) book(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	clientLimit := auth.Limit{Max: s.setting(ctx, SettingClientPerHour, defaultClientPerHour), Window: time.Hour}
	if _, err := s.takeClient(r, "book", clientLimit); err != nil {
		return err
	}
	var in BookInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	p, u, err := s.publicPageBySlug(ctx, s.st.Reader(), r.PathValue("slug"))
	if err != nil {
		return err
	}
	now := s.now()
	fake := func() error {
		start := in.Start.UTC().Truncate(time.Minute)
		httpapi.JSON(w, http.StatusCreated, HeldDTO{Held: true, Start: start, End: start.Add(time.Duration(p.DurationMin) * time.Minute),
			DurationMin: p.DurationMin, HoldUntil: now.Add(holdFor).UTC()})
		return nil
	}
	if strings.TrimSpace(in.Website) != "" {
		return fake() // a bot filled in the hidden field: it learns nothing
	}
	if open, err := s.open(ctx, s.st.Reader(), p, u); err != nil {
		return err
	} else if !open {
		return errClosed
	}
	if f := in.normalize(p.TimeZone); f != nil {
		return invalid(f)
	}
	if err := s.human.Verify(ctx, in.CaptchaToken); err != nil {
		return err
	}
	// One owner cannot use up the limit of all pages.
	undoOwner, ok := s.a.Auth.Take(fmt.Sprintf("booking:owner:%d", u.ID), auth.Limit{Max: s.setting(ctx, SettingOwnerPerHour, defaultOwnerPerHour), Window: time.Hour})
	if !ok {
		return rateLimited(time.Hour)
	}
	undoAll, ok := s.a.Auth.Take("booking:all", auth.Limit{Max: s.setting(ctx, SettingPerHour, defaultPerHour), Window: time.Hour})
	if !ok {
		undoOwner()
		s.log.Warn("booking: limit of booking requests per hour reached")
		return rateLimited(time.Hour)
	}
	mac, err := s.rcptMAC(ctx, in.Email)
	if err != nil {
		return err
	}
	if out, err := s.optedOut(ctx, mac); err != nil {
		return err
	} else if out {
		// The address asked for no booking mail: nothing is held or sent.
		// The person can allow it again with the link of an earlier mail.
		undoOwner()
		undoAll()
		return errOptedOut
	}
	held, err := s.hold(ctx, p, u, &in, mac, now)
	if err != nil {
		var he *httpapi.Error
		if !errors.As(err, &he) || he.Status != http.StatusTooManyRequests {
			undoOwner()
			undoAll()
		}
		return err
	}
	httpapi.JSON(w, http.StatusCreated, held)
	return nil
}

// caps refuses a booking when the page or the owner has had their share of
// confirmed bookings in the last 24 hours (stored rows, and for the owner
// rate events that survive a deleted page).
func (s *service) caps(ctx context.Context, tx *store.Tx, p *page, now time.Time, except int64) error {
	var made int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM booking_bookings WHERE page_id = ? AND id != ? AND status = 'confirmed'
		AND confirmed_at > ?`, p.ID, except, now.Add(-24*time.Hour).UnixMilli()).Scan(&made); err != nil {
		return err
	}
	if perPage := s.setting(ctx, SettingPagePerDay, defaultPagePerDay); made >= perPage {
		s.log.Info("booking: daily cap of a page reached", "page", p.ID, "cap", perPage)
		return &httpapi.Error{Status: http.StatusTooManyRequests, Code: "page_busy", Message: "This page takes no more bookings today."}
	}
	owner, err := tx.CountRateEvents(ctx, ownerBucket(p.UserID), now.Add(-24*time.Hour))
	if err != nil {
		return err
	}
	if perOwner := s.setting(ctx, SettingOwnerPerDay, defaultOwnerPerDay); owner >= perOwner {
		s.log.Info("booking: daily cap of an owner reached", "user", p.UserID, "cap", perOwner)
		return &httpapi.Error{Status: http.StatusTooManyRequests, Code: "page_busy", Message: "This page takes no more bookings today."}
	}
	return nil
}

func ownerBucket(userID int64) string { return fmt.Sprintf("booking:confirmed:%d", userID) }

// hold stores a request: the slot is held, the visitor's input sealed to
// the owner's key, the owner's notice made and sealed (filed only on
// confirmation), and the visitor's confirm mail queued on behalf of the
// owner, all in one transaction.
func (s *service) hold(ctx context.Context, p *page, u *store.User, in *BookInput, mac []byte, now time.Time) (*HeldDTO, error) {
	start := in.Start.UTC().Truncate(time.Minute)
	end := start.Add(time.Duration(p.DurationMin) * time.Minute)
	pub, err := s.st.ActivePublicKey(ctx, u.ID)
	if errors.Is(err, store.ErrNotFound) {
		s.log.Warn("booking: owner has no key, booking refused", "user", u.ID)
		return nil, errUnavailable
	}
	if err != nil {
		return nil, err
	}
	d := Details{Name: in.Name, Email: in.Email, Note: in.Note}
	details, err := sealDetails(pub, d)
	if err != nil {
		return nil, err
	}
	confirmTok, confirmHash := newToken()
	_, placeholder := newToken() // the cancel token is made on confirmation
	b := &bookingInfo{pageID: p.ID, userID: u.ID, uid: randHex(16) + "@" + s.noticeDomain(ctx), start: start, end: end,
		status: statusHeld, title: p.Title, location: p.Location, slug: p.Slug, pageTZ: p.TimeZone,
		email: in.Email, lang: in.Lang, tz: in.TimeZone, ownerEmail: u.Email, ownerStatus: u.Status}
	l := s.links(ctx, b)
	l.confirm = s.a.Cfg.WebURL("/book/confirm#" + confirmTok)
	vm, err := s.visitorMessage(ctx, b, mailRequest, l, false)
	if err != nil {
		return nil, err
	}
	if vm == nil {
		// Without the confirm mail nobody could confirm.
		return nil, errUnavailable
	}
	defer vm.Close()
	subject, body := ownerNew(s.ownerLang(ctx, u.ID), b, d, s.manageURL())
	desc := d.Name + " <" + d.Email + ">"
	if d.Note != "" {
		desc += "\n\n" + d.Note
	}
	notice, err := s.sealNotice(ctx, pub, b, subject, body, event{uid: b.uid, start: start, end: end,
		summary: p.Title + ": " + d.Name, location: p.Location, description: desc})
	if err != nil {
		return nil, err
	}
	holdUntil := now.Add(holdFor)
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		cur, err := ownPage(ctx, tx, u.ID, p.ID)
		if err != nil {
			return err
		}
		if cur.Paused {
			return errClosed
		}
		if n, err := rcptRequests(ctx, tx, mac, now); err != nil {
			return err
		} else if n >= s.setting(ctx, SettingRcptPerDay, defaultRcptPerDay) {
			return rateLimited(24 * time.Hour)
		}
		if err := s.caps(ctx, tx, cur, now, 0); err != nil {
			return err
		}
		busy, booked, err := conflictsFor(ctx, tx, cur, start, end, now, 0)
		if err != nil {
			return err
		}
		if !SlotFree(cur.rules(), now, start, busy, booked) {
			return errSlotTaken
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO booking_bookings (page_id, user_id, uid, start_at, end_at, status, cancel_hash,
			confirm_hash, hold_until, details, email, lang, tz, notice, notice_meta, notice_size, notice_msgid, created_at)
			VALUES (?, ?, ?, ?, ?, 'held', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			p.ID, u.ID, b.uid, start.UnixMilli(), end.UnixMilli(), placeholder, confirmHash, holdUntil.UnixMilli(), details,
			in.Email, in.Lang, in.TimeZone, notice.msg, notice.meta, notice.size, notice.msgID, tx.Now()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO booking_rcpt_events (mac, at) VALUES (?, ?)`, mac, now.UnixMilli()); err != nil {
			return err
		}
		if err := s.submitVisitor(ctx, tx, b, vm, submit.SourceBookingRequest); err != nil {
			// The owner may not send now (limit, suspension, flag, account):
			// nothing is held.
			s.log.Info("booking: request mail refused, nothing held", "user", u.ID, "err", err)
			return errUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &HeldDTO{Held: true, Start: start, End: end, DurationMin: p.DurationMin, HoldUntil: holdUntil.UTC()}, nil
}

// newToken is a random link token and its SHA-256.
func newToken() (string, []byte) {
	var tok [32]byte
	_, _ = rand.Read(tok[:])
	t := base64.RawURLEncoding.EncodeToString(tok[:])
	sum := sha256.Sum256([]byte(t))
	return t, sum[:]
}

// ---------------------------------------------------------------- confirm link

// ConfirmInfo answers the confirm and cancel pages. Title and location
// show only once the booking is confirmed.
type ConfirmInfo struct {
	Title       string    `json:"title"`
	Location    string    `json:"location"`
	Start       time.Time `json:"start"`
	End         time.Time `json:"end"`
	TimeZone    string    `json:"timeZone"`
	Status      string    `json:"status"` // held | confirmed | cancelled | expired
	Cancellable bool      `json:"cancellable"`
	Mailed      bool      `json:"mailed"` // the confirmation with the cancel link went out
}

type tokenInput struct {
	Token string `json:"token"`
}

func tokenHash(tok string) ([]byte, bool) {
	tok = strings.TrimSpace(tok)
	if tok == "" || len(tok) > 100 {
		return nil, false
	}
	sum := sha256.Sum256([]byte(tok))
	return sum[:], true
}

func (s *service) byConfirmToken(w http.ResponseWriter, r *http.Request) (*bookingInfo, error) {
	if _, err := s.takeClient(r, "cancel", cancelLimit); err != nil {
		return nil, err
	}
	var in tokenInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return nil, err
	}
	h, ok := tokenHash(in.Token)
	if !ok {
		return nil, store.ErrNotFound
	}
	return loadInfo(r.Context(), s.st.Reader(), `b.confirm_hash = ?`, h)
}

func (s *service) infoOf(b *bookingInfo) ConfirmInfo {
	c := ConfirmInfo{Start: b.start, End: b.end, TimeZone: b.pageTZ, Status: b.status}
	switch b.status {
	case statusHeld:
		if !b.holdUntil.Valid || b.holdUntil.Int64 <= s.now().UnixMilli() {
			c.Status = "expired"
		}
	case statusConfirmed:
		c.Title, c.Location = b.title, b.location
		c.Cancellable = b.start.After(s.now())
	}
	return c
}

func (s *service) confirmInfo(w http.ResponseWriter, r *http.Request) error {
	b, err := s.byConfirmToken(w, r)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, s.infoOf(b))
	return nil
}

// confirm is POST /api/public/booking/confirm {token}: the visitor confirms
// a held request. The booking then counts: the owner's sealed notice is
// filed, the page's title and location are frozen on the booking, and the
// visitor gets the confirmation with the calendar file and the cancel
// link. A confirmed booking answers the same again.
func (s *service) confirm(w http.ResponseWriter, r *http.Request) error {
	b, err := s.byConfirmToken(w, r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	if b.status != statusHeld {
		httpapi.JSON(w, http.StatusOK, s.infoOf(b))
		return nil
	}
	now := s.now()
	if !b.holdUntil.Valid || b.holdUntil.Int64 <= now.UnixMilli() {
		return errExpired
	}
	p, u, err := s.publicPageBySlug(ctx, s.st.Reader(), b.slug)
	if err != nil {
		return err
	}
	if open, err := s.open(ctx, s.st.Reader(), p, u); err != nil {
		return err
	} else if !open {
		return errClosed
	}
	// Frozen from now on: later mails use these, not the page's text.
	b.title, b.location, b.ownerStatus = p.Title, p.Location, u.Status
	cancelTok, cancelHash := newToken()
	l := s.links(ctx, b)
	l.cancel = s.a.Cfg.WebURL("/book/cancel#" + cancelTok)
	vm, err := s.visitorMessage(ctx, b, mailConfirm, l, false)
	if err != nil {
		return err
	}
	if vm != nil {
		defer vm.Close()
	}
	var n sealedNotice
	var created int64
	if err := s.st.Reader().QueryRowContext(ctx, `SELECT notice, notice_meta, notice_size, notice_msgid, created_at FROM booking_bookings
		WHERE id = ?`, b.id).Scan(&n.msg, &n.meta, &n.size, &n.msgID, &created); err != nil {
		return err
	}
	notice, inbox, err := s.fileNotice(ctx, b, &n, time.UnixMilli(created))
	if err != nil {
		return err
	}
	defer notice.Close()
	var reminder any
	if b.start.Sub(now) > reminderMinAhead {
		reminder = b.start.Add(-reminderBefore).UnixMilli()
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		cur, err := ownPage(ctx, tx, b.userID, b.pageID)
		if err != nil {
			return err
		}
		if err := s.caps(ctx, tx, cur, now, b.id); err != nil {
			return err
		}
		busy, booked, err := conflictsFor(ctx, tx, cur, b.start, b.end, now, b.id)
		if err != nil {
			return err
		}
		if !SlotFree(cur.rules(), now, b.start, busy, booked) {
			return errSlotTaken
		}
		res, err := tx.ExecContext(ctx, `UPDATE booking_bookings SET status = 'confirmed', confirmed_at = ?, cancel_hash = ?,
			confirm_hash = NULL, hold_until = NULL, title = ?, location = ?, reminder_due = ?, notice = NULL, notice_meta = NULL,
			notice_size = NULL, notice_msgid = NULL WHERE id = ? AND status = 'held' AND hold_until > ?`,
			now.UnixMilli(), cancelHash, b.title, b.location, reminder, b.id, now.UnixMilli())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errExpired
		}
		if _, err := tx.AppendMessage(ctx, store.AppendParams{MailboxID: inbox, Message: notice, IgnoreQuota: true}); err != nil {
			return err
		}
		if err := tx.RecordRateEvents(ctx, ownerBucket(b.userID), 1); err != nil {
			return err
		}
		if err := s.submitVisitor(ctx, tx, b, vm, submit.SourceBooking); err != nil {
			s.log.Info("booking: confirmation mail refused, not confirmed", "user", b.userID, "err", err)
			return errUnavailable
		}
		return nil
	})
	if err != nil {
		return err
	}
	b.status = statusConfirmed
	info := s.infoOf(b)
	info.Mailed = vm != nil
	httpapi.JSON(w, http.StatusOK, info)
	return nil
}

// ---------------------------------------------------------------- cancel link

func (s *service) byCancelToken(w http.ResponseWriter, r *http.Request) (*bookingInfo, error) {
	if _, err := s.takeClient(r, "cancel", cancelLimit); err != nil {
		return nil, err
	}
	var in tokenInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return nil, err
	}
	h, ok := tokenHash(in.Token)
	if !ok {
		return nil, store.ErrNotFound
	}
	return loadInfo(r.Context(), s.st.Reader(), `b.cancel_hash = ? AND b.status != 'held'`, h)
}

func (s *service) cancelInfo(w http.ResponseWriter, r *http.Request) error {
	b, err := s.byCancelToken(w, r)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, s.infoOf(b))
	return nil
}

func (s *service) visitorCancel(w http.ResponseWriter, r *http.Request) error {
	b, err := s.byCancelToken(w, r)
	if err != nil {
		return err
	}
	if b.status == statusConfirmed {
		if !b.start.After(s.now()) {
			return errTooLate
		}
		if err := s.cancel(r.Context(), b.id, cancelByVisitor); err != nil && !errors.Is(err, errAlreadyCancelled) {
			return err
		}
		b.status = statusCancelled
		s.log.Info("booking: cancelled by the visitor", "booking", b.id)
	}
	httpapi.JSON(w, http.StatusOK, s.infoOf(b))
	return nil
}
