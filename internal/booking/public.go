package booking

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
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
	over, err := overLimit(ctx, s.st, q, p, u.TierID)
	return !over, err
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
		TimeZone: p.TimeZone, HorizonDays: p.HorizonDays, HasLocation: p.Location != "", Open: open, CaptchaSiteKey: s.human.SiteKey, CaptchaURL: s.human.FrameURL})
	return nil
}

// conflictsFor loads what blocks slots of p in [from, to): the uploaded busy
// times and the owner's bookings on other pages (busy), and this page's
// bookings (booked; they also count against the daily cap). A day is added
// on each side for buffers and local days.
func conflictsFor(ctx context.Context, q queryer, p *page, from, to time.Time) (busy, booked []Interval, err error) {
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
	other, err := read(`SELECT start_at, end_at FROM booking_bookings WHERE user_id = ? AND page_id != ? AND status = 'confirmed'
		AND end_at > ? AND start_at < ?`, p.UserID, p.ID, lo, hi)
	if err != nil {
		return nil, nil, err
	}
	booked, err = read(`SELECT start_at, end_at FROM booking_bookings WHERE page_id = ? AND status = 'confirmed'
		AND end_at > ? AND start_at < ?`, p.ID, lo, hi)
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
		busy, booked, err := conflictsFor(ctx, s.st.Reader(), p, from, to)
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

// BookedDTO answers a booking.
type BookedDTO struct {
	Start       time.Time `json:"start"`
	End         time.Time `json:"end"`
	Title       string    `json:"title"`
	Location    string    `json:"location"`
	DurationMin int       `json:"durationMin"`
	// Mailed: a confirmation with the cancel link was queued.
	Mailed bool `json:"mailed"`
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

// validEmail accepts a plain address we can send to: ASCII local part (no
// SMTPUTF8 outbound), no spaces, quotes or brackets.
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

// rcptKey is the memory bucket of a recipient address (hashed, lower case,
// without +tag).
func rcptKey(email string) string {
	a := strings.ToLower(email)
	if at := strings.LastIndexByte(a, '@'); at > 0 {
		local := a[:at]
		if i := strings.IndexByte(local, '+'); i > 0 {
			local = local[:i]
		}
		a = local + a[at:]
	}
	sum := sha256.Sum256([]byte(a))
	return "booking:rcpt:" + hex.EncodeToString(sum[:16])
}

var (
	errSlotTaken   = httpapi.Conflict("slot_taken", "This time is no longer free. Please choose another one.")
	errClosed      = httpapi.Conflict("closed", "This page is not taking bookings right now.")
	errUnavailable = &httpapi.Error{Status: http.StatusServiceUnavailable, Code: "booking_unavailable", Message: "This page cannot take bookings right now. Please try again later."}
)

func errBusyPage(window time.Duration) error {
	return &auth.RateLimitedError{RetryAfter: window}
}

// book is POST /api/public/booking/{slug}/book.
//
// The per-client limit comes first, so every attempt counts. The visitor's
// input is sealed to the owner's key before the write; the owner's notice
// is sealed into their inbox and the confirmation queued in the same
// transaction as the booking (a sending limit of the owner refuses all of
// it).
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
	if strings.TrimSpace(in.Website) != "" {
		// A bot filled in the hidden field: it learns nothing.
		httpapi.JSON(w, http.StatusCreated, BookedDTO{Start: in.Start.UTC(), End: in.Start.Add(time.Duration(p.DurationMin) * time.Minute).UTC(),
			Title: p.Title, DurationMin: p.DurationMin})
		return nil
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
	undoRcpt, ok := s.a.Auth.Take(rcptKey(in.Email), auth.Limit{Max: s.setting(ctx, SettingRcptPerDay, defaultRcptPerDay), Window: 24 * time.Hour})
	if !ok {
		return &auth.RateLimitedError{RetryAfter: 24 * time.Hour}
	}
	undoAll, ok := s.a.Auth.Take("booking:all", auth.Limit{Max: s.setting(ctx, SettingPerHour, defaultPerHour), Window: time.Hour})
	if !ok {
		undoRcpt()
		s.log.Warn("booking: limit of bookings per hour reached")
		return &auth.RateLimitedError{RetryAfter: time.Hour}
	}
	booked, err := s.place(ctx, p, u, &in)
	if err != nil {
		undoRcpt()
		undoAll()
		return err
	}
	httpapi.JSON(w, http.StatusCreated, booked)
	return nil
}

// place stores a booking, files the owner's notice and queues the
// visitor's confirmation.
func (s *service) place(ctx context.Context, p *page, u *store.User, in *BookInput) (*BookedDTO, error) {
	start := in.Start.UTC().Truncate(time.Minute)
	end := start.Add(time.Duration(p.DurationMin) * time.Minute)
	details, err := s.sealDetails(ctx, u.ID, Details{Name: in.Name, Email: in.Email, Note: in.Note})
	if errors.Is(err, store.ErrNotFound) {
		s.log.Warn("booking: owner has no key, booking refused", "user", u.ID)
		return nil, errUnavailable
	}
	if err != nil {
		return nil, err
	}
	var tok [32]byte
	_, _ = rand.Read(tok[:])
	token := base64.RawURLEncoding.EncodeToString(tok[:])
	hash := sha256.Sum256([]byte(token))
	b := &bookingInfo{pageID: p.ID, userID: u.ID, uid: randHex(16) + "@" + s.noticeDomain(ctx), start: start, end: end,
		status: statusConfirmed, title: p.Title, location: p.Location, slug: p.Slug, pageTZ: p.TimeZone,
		email: in.Email, lang: in.Lang, tz: in.TimeZone, ownerEmail: u.Email}

	vm, err := s.visitorMessage(ctx, b, "confirm", s.a.Cfg.WebURL("/book/cancel#"+token), false)
	if err != nil {
		return nil, err
	}
	if vm != nil {
		defer vm.Close()
	}
	d := Details{Name: in.Name, Email: in.Email, Note: in.Note}
	subject, body := ownerNew(s.ownerLang(ctx, u.ID), b, d, s.manageURL())
	desc := d.Name + " <" + d.Email + ">"
	if d.Note != "" {
		desc += "\n\n" + d.Note
	}
	notice, inbox, err := s.ownerNotice(ctx, b, subject, body, event{uid: b.uid, start: start, end: end,
		summary: p.Title + ": " + d.Name, location: p.Location, description: desc})
	if err != nil {
		return nil, err
	}
	defer notice.Close()

	pagePerDay := s.setting(ctx, SettingPagePerDay, defaultPagePerDay)
	now := s.now()
	var reminder any
	if start.Sub(now) > reminderMinAhead {
		reminder = start.Add(-reminderBefore).UnixMilli()
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		cur, err := ownPage(ctx, tx, u.ID, p.ID)
		if err != nil {
			return err
		}
		if cur.Paused {
			return errClosed
		}
		var made int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM booking_bookings WHERE page_id = ? AND created_at > ?`,
			p.ID, now.Add(-24*time.Hour).UnixMilli()).Scan(&made); err != nil {
			return err
		}
		if made >= pagePerDay {
			s.log.Warn("booking: daily cap of a page reached", "page", p.ID, "cap", pagePerDay)
			return errBusyPage(time.Hour)
		}
		busy, booked, err := conflictsFor(ctx, tx, cur, start, end)
		if err != nil {
			return err
		}
		if !SlotFree(cur.rules(), now, start, busy, booked) {
			return errSlotTaken
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO booking_bookings (page_id, user_id, uid, start_at, end_at, status, cancel_hash,
			details, email, lang, tz, reminder_due, created_at) VALUES (?, ?, ?, ?, ?, 'confirmed', ?, ?, ?, ?, ?, ?, ?)`,
			p.ID, u.ID, b.uid, start.UnixMilli(), end.UnixMilli(), hash[:], details, in.Email, in.Lang, in.TimeZone, reminder, tx.Now())
		if err != nil {
			return err
		}
		if b.id, err = res.LastInsertId(); err != nil {
			return err
		}
		if _, err := tx.AppendMessage(ctx, store.AppendParams{MailboxID: inbox, Message: notice, IgnoreQuota: true}); err != nil {
			return err
		}
		return s.submitVisitor(ctx, tx, b, vm)
	})
	var le *submit.LimitError
	if errors.As(err, &le) {
		// The owner's sending limit: the confirmation cannot go out, so
		// nothing is booked.
		s.log.Info("booking: owner's sending limit reached, booking refused", "user", u.ID, "limit", le.Limit)
		return nil, errUnavailable
	}
	if err != nil {
		return nil, err
	}
	return &BookedDTO{Start: start, End: end, Title: p.Title, Location: p.Location, DurationMin: p.DurationMin, Mailed: vm != nil}, nil
}

// ---------------------------------------------------------------- cancel link

// CancelInfo answers the cancel page.
type CancelInfo struct {
	Title       string    `json:"title"`
	Start       time.Time `json:"start"`
	End         time.Time `json:"end"`
	TimeZone    string    `json:"timeZone"`
	Status      string    `json:"status"`
	Cancellable bool      `json:"cancellable"`
}

type tokenInput struct {
	Token string `json:"token"`
}

func (s *service) byToken(w http.ResponseWriter, r *http.Request) (*bookingInfo, error) {
	if _, err := s.takeClient(r, "cancel", cancelLimit); err != nil {
		return nil, err
	}
	var in tokenInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return nil, err
	}
	tok := strings.TrimSpace(in.Token)
	if tok == "" || len(tok) > 100 {
		return nil, store.ErrNotFound
	}
	sum := sha256.Sum256([]byte(tok))
	return loadInfo(r.Context(), s.st.Reader(), `b.cancel_hash = ?`, sum[:])
}

func (s *service) cancelInfoOf(b *bookingInfo) CancelInfo {
	return CancelInfo{Title: b.title, Start: b.start, End: b.end, TimeZone: b.pageTZ, Status: b.status,
		Cancellable: b.status == statusConfirmed && b.start.After(s.now())}
}

func (s *service) cancelInfo(w http.ResponseWriter, r *http.Request) error {
	b, err := s.byToken(w, r)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, s.cancelInfoOf(b))
	return nil
}

func (s *service) visitorCancel(w http.ResponseWriter, r *http.Request) error {
	b, err := s.byToken(w, r)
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
	httpapi.JSON(w, http.StatusOK, s.cancelInfoOf(b))
	return nil
}
