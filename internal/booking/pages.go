package booking

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Limits of a page. The settings page mirrors them in
// web/src/features/booking/types.ts (PAGE_LIMITS): change both together.
const (
	MaxTitle        = 120  // runes
	MaxDescription  = 2000 // runes
	MaxLocation     = 300  // runes
	MaxBuffer       = 240  // minutes, before and after
	MaxNoticeHours  = 720  // 30 days
	MaxHorizonDays  = 365
	MaxPerDayCap    = 50
	MaxWindowsDay   = 6
	MaxCalendars    = 20
	MaxBusyRange    = 400 * 24 * time.Hour
	MaxBusyIntervls = 5000
)

// Durations a page may offer, in minutes.
var Durations = []int{15, 30, 45, 60, 90}

var slugRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// reservedSlugs are path words of the web app and names that could pass
// for the service itself. Not here on purpose: beratung, sales,
// consultation and termin, for the operator's own sales page (docs/BILLING.md,
// "Custom plans"; the first account to take one has it).
var reservedSlugs = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
		cancel confirm optout opt-out unsubscribe book booking bookings new edit create delete page pages
		admin administrator api app apps settings account accounts login logout signin sign-in signup sign-up
		register password reset recover recovery verify verification setup auth oauth sso 2fa
		help support contact abuse report melden postmaster hostmaster webmaster security privacy datenschutz
		legal impressum imprint terms agb billing pay payment payments invoice invoices checkout pricing preise
		plan plans status news blog jobs about team staff official owner moderator mod system service
		noreply no-reply donotreply root www mail email webmail inbox calendar contacts domains notices
		dav caldav carddav imap smtp pop3 mx dkim dmarc spf autoconfig autodiscover test demo example
		uplance uplance-mail uplancemail uplance-email uplancecloud uplance-cloud casacloner
		google gmail microsoft outlook apple icloud paypal amazon stripe meta facebook instagram whatsapp
		telegram discord bank sparkasse volksbank dhl post zoom teams`) {
		m[w] = true
	}
	return m
}()

// slugHold is how long a deleted or renamed page's slug stays blocked for
// other accounts.
const slugHold = 30 * 24 * time.Hour

// slugBlocked reports whether a slug is held for another account.
func slugBlocked(ctx context.Context, tx *store.Tx, slug string, userID int64, now int64) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM booking_slug_holds WHERE slug = ? AND until > ?
		AND (user_id IS NULL OR user_id != ?)`, slug, now, userID).Scan(&n)
	return n > 0, err
}

func holdSlug(ctx context.Context, tx *store.Tx, slug string, userID int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO booking_slug_holds (slug, user_id, until) VALUES (?, ?, ?)
		ON CONFLICT (slug) DO UPDATE SET user_id = excluded.user_id, until = excluded.until`,
		slug, userID, time.UnixMilli(tx.Now()).Add(slugHold).UnixMilli())
	return err
}

func pageChangeBucket(userID int64) string {
	return "booking:pagechange:" + strconv.FormatInt(userID, 10)
}

// pageChange counts creating or deleting a page against the account's
// daily number (stored rate events): deleting and recreating pages does
// not reset the per-page caps faster than this.
func (s *service) pageChange(ctx context.Context, tx *store.Tx, userID int64) error {
	n, err := tx.CountRateEvents(ctx, pageChangeBucket(userID), time.UnixMilli(tx.Now()).Add(-24*time.Hour))
	if err != nil {
		return err
	}
	if n >= s.setting(ctx, SettingPageChanges, defaultPageChanges) {
		return &httpapi.Error{Status: http.StatusTooManyRequests, Code: "page_changes", Message: "Too many booking pages created or deleted today. Try again tomorrow."}
	}
	return tx.RecordRateEvents(ctx, pageChangeBucket(userID), 1)
}

// checkContent runs the page's public text through the outbound spam
// checks (submit.TextScanner): it goes out in mails from our system
// address, so obvious phishing or spam is refused.
func (s *service) checkContent(ctx context.Context, userID int64, in *PageInput) error {
	refuse, reasons, err := s.scan.ScanText(ctx, userID, in.Title, in.Title+"\n\n"+in.Description+"\n\n"+in.Location)
	if err != nil {
		return err
	}
	if refuse {
		s.log.Info("booking: page text refused by the spam check", "user", userID, "reasons", reasons)
		return &httpapi.Error{Status: http.StatusUnprocessableEntity, Code: "content_refused",
			Message: "The title, description or location look like spam or phishing. Please change them."}
	}
	return nil
}

// ValidSlug reports whether s may be a page's slug (3 to 40 of a-z, 0-9 and
// single inner hyphens, not reserved).
func ValidSlug(s string) bool {
	return len(s) >= 3 && len(s) <= 40 && slugRe.MatchString(s) && !reservedSlugs[s]
}

// page is a booking_pages row.
type page struct {
	ID           int64
	UserID       int64
	Slug         string
	Title        string
	Description  string
	DurationMin  int
	TimeZone     string
	Windows      []Window
	BufferBefore int
	BufferAfter  int
	NoticeHours  int
	HorizonDays  int
	MaxPerDay    int
	Location     string
	CalendarIDs  []int64
	FreeBusy     bool
	BusyFrom     sql.NullInt64
	BusyUntil    sql.NullInt64
	BusyUpdated  sql.NullInt64
	Paused       bool
	CreatedAt    int64
	UpdatedAt    int64
}

const pageCols = `id, user_id, slug, title, description, duration_min, time_zone, availability, buffer_before_min,
	buffer_after_min, min_notice_hours, horizon_days, max_per_day, location, calendar_ids, freebusy, busy_from,
	busy_until, busy_updated_at, paused, created_at, updated_at`

func scanPage(sc interface{ Scan(...any) error }) (*page, error) {
	var p page
	var avail, cals string
	err := sc.Scan(&p.ID, &p.UserID, &p.Slug, &p.Title, &p.Description, &p.DurationMin, &p.TimeZone, &avail,
		&p.BufferBefore, &p.BufferAfter, &p.NoticeHours, &p.HorizonDays, &p.MaxPerDay, &p.Location, &cals,
		&p.FreeBusy, &p.BusyFrom, &p.BusyUntil, &p.BusyUpdated, &p.Paused, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal([]byte(avail), &p.Windows) != nil || p.Windows == nil {
		p.Windows = []Window{}
	}
	if json.Unmarshal([]byte(cals), &p.CalendarIDs) != nil || p.CalendarIDs == nil {
		p.CalendarIDs = []int64{}
	}
	return &p, nil
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// ownPage is the user's page id; another user's page is not found.
func ownPage(ctx context.Context, q queryer, userID, id int64) (*page, error) {
	return scanPage(q.QueryRowContext(ctx, `SELECT `+pageCols+` FROM booking_pages WHERE id = ? AND user_id = ?`, id, userID))
}

// rules are the page's slot rules (the time zone was checked when saved).
func (p *page) rules() Rules {
	loc, err := time.LoadLocation(p.TimeZone)
	if err != nil {
		loc = time.UTC
	}
	return Rules{Loc: loc, Duration: time.Duration(p.DurationMin) * time.Minute,
		BufferBefore: time.Duration(p.BufferBefore) * time.Minute, BufferAfter: time.Duration(p.BufferAfter) * time.Minute,
		Notice: time.Duration(p.NoticeHours) * time.Hour, HorizonDays: p.HorizonDays, MaxPerDay: p.MaxPerDay, Windows: p.Windows}
}

// PageInput is the body of POST and PUT /api/booking/pages.
type PageInput struct {
	Slug            string   `json:"slug"`
	Title           string   `json:"title"`
	Description     string   `json:"description"`
	DurationMin     int      `json:"durationMin"`
	TimeZone        string   `json:"timeZone"`
	Availability    []Window `json:"availability"`
	BufferBeforeMin int      `json:"bufferBeforeMin"`
	BufferAfterMin  int      `json:"bufferAfterMin"`
	MinNoticeHours  int      `json:"minNoticeHours"`
	HorizonDays     int      `json:"horizonDays"`
	MaxPerDay       int      `json:"maxPerDay"`
	Location        string   `json:"location"`
	CalendarIDs     []int64  `json:"calendarIds"`
	FreeBusy        bool     `json:"freeBusy"`
	Paused          bool     `json:"paused"`
}

// cleanText trims s, turns CR LF into LF and drops other control and
// format characters (except newlines when multi).
func cleanText(s string, multi bool) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.Map(func(r rune) rune {
		if r == '\n' && multi {
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			if r == '\t' || r == '\n' {
				return ' '
			}
			return -1
		}
		return r
	}, s)
	if !multi {
		s = strings.Join(strings.Fields(s), " ")
	}
	return strings.TrimSpace(s)
}

// normalize trims the input and returns the refused fields, or nil.
func (in *PageInput) normalize() map[string]string {
	f := map[string]string{}
	in.Slug = strings.ToLower(strings.TrimSpace(in.Slug))
	if !ValidSlug(in.Slug) {
		if reservedSlugs[in.Slug] {
			f["slug"] = "reserved"
		} else {
			f["slug"] = "invalid"
		}
	}
	in.Title = cleanText(in.Title, false)
	switch {
	case in.Title == "":
		f["title"] = "required"
	case utf8.RuneCountInString(in.Title) > MaxTitle:
		f["title"] = "too_long"
	}
	in.Description = cleanText(in.Description, true)
	if utf8.RuneCountInString(in.Description) > MaxDescription {
		f["description"] = "too_long"
	}
	in.Location = cleanText(in.Location, false)
	if utf8.RuneCountInString(in.Location) > MaxLocation {
		f["location"] = "too_long"
	}
	if !slices.Contains(Durations, in.DurationMin) {
		f["durationMin"] = "invalid"
	}
	in.TimeZone = strings.TrimSpace(in.TimeZone)
	if in.TimeZone == "" || in.TimeZone == "Local" {
		f["timeZone"] = "invalid"
	} else if _, err := time.LoadLocation(in.TimeZone); err != nil {
		f["timeZone"] = "invalid"
	}
	if r := validWindows(in.Availability); r != "" {
		f["availability"] = r
	}
	if in.Availability == nil {
		in.Availability = []Window{}
	}
	for k, v := range map[string]int{"bufferBeforeMin": in.BufferBeforeMin, "bufferAfterMin": in.BufferAfterMin} {
		if v < 0 || v > MaxBuffer || v%5 != 0 {
			f[k] = "invalid"
		}
	}
	if in.MinNoticeHours < 0 || in.MinNoticeHours > MaxNoticeHours {
		f["minNoticeHours"] = "invalid"
	}
	if in.HorizonDays < 1 || in.HorizonDays > MaxHorizonDays {
		f["horizonDays"] = "invalid"
	}
	if in.MaxPerDay < 0 || in.MaxPerDay > MaxPerDayCap {
		f["maxPerDay"] = "invalid"
	}
	if len(in.CalendarIDs) > MaxCalendars {
		f["calendarIds"] = "too_many"
	}
	if in.CalendarIDs == nil {
		in.CalendarIDs = []int64{}
	}
	slices.Sort(in.CalendarIDs)
	in.CalendarIDs = slices.Compact(in.CalendarIDs)
	if len(f) == 0 {
		return nil
	}
	return f
}

// validWindows checks the weekly availability: whole 5 minutes within a
// day, start before end, at most MaxWindowsDay a day, none overlapping.
func validWindows(ws []Window) string {
	per := [7][]Window{}
	for _, w := range ws {
		if w.Day < 0 || w.Day > 6 || w.Start < 0 || w.End > 1440 || w.Start >= w.End || w.Start%5 != 0 || w.End%5 != 0 {
			return "invalid"
		}
		per[w.Day] = append(per[w.Day], w)
	}
	for _, d := range per {
		if len(d) > MaxWindowsDay {
			return "too_many"
		}
		slices.SortFunc(d, func(a, b Window) int { return a.Start - b.Start })
		for i := 1; i < len(d); i++ {
			if d[i].Start < d[i-1].End {
				return "overlap"
			}
		}
	}
	return ""
}

func invalid(fields map[string]string) *httpapi.Error { return httpapi.Invalid(fields) }

// PageDTO is a page for its owner.
type PageDTO struct {
	ID              int64      `json:"id"`
	Slug            string     `json:"slug"`
	URL             string     `json:"url"`
	Title           string     `json:"title"`
	Description     string     `json:"description"`
	DurationMin     int        `json:"durationMin"`
	TimeZone        string     `json:"timeZone"`
	Availability    []Window   `json:"availability"`
	BufferBeforeMin int        `json:"bufferBeforeMin"`
	BufferAfterMin  int        `json:"bufferAfterMin"`
	MinNoticeHours  int        `json:"minNoticeHours"`
	HorizonDays     int        `json:"horizonDays"`
	MaxPerDay       int        `json:"maxPerDay"`
	Location        string     `json:"location"`
	CalendarIDs     []int64    `json:"calendarIds"`
	FreeBusy        bool       `json:"freeBusy"`
	BusyUntil       *time.Time `json:"busyUntil"`
	BusyUpdatedAt   *time.Time `json:"busyUpdatedAt"`
	Paused          bool       `json:"paused"`
	// OverLimit: beyond the plan's number of pages (after a downgrade); it
	// takes no bookings until another page is deleted or the plan allows it.
	OverLimit bool      `json:"overLimit"`
	Upcoming  int       `json:"upcoming"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func msPtr(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := time.UnixMilli(v.Int64).UTC()
	return &t
}

func (s *service) pageDTO(p *page, overLimit bool, upcoming int) PageDTO {
	return PageDTO{ID: p.ID, Slug: p.Slug, URL: s.a.Cfg.WebURL("/book/" + p.Slug), Title: p.Title, Description: p.Description,
		DurationMin: p.DurationMin, TimeZone: p.TimeZone, Availability: p.Windows, BufferBeforeMin: p.BufferBefore,
		BufferAfterMin: p.BufferAfter, MinNoticeHours: p.NoticeHours, HorizonDays: p.HorizonDays, MaxPerDay: p.MaxPerDay,
		Location: p.Location, CalendarIDs: p.CalendarIDs, FreeBusy: p.FreeBusy, BusyUntil: msPtr(p.BusyUntil),
		BusyUpdatedAt: msPtr(p.BusyUpdated), Paused: p.Paused, OverLimit: overLimit, Upcoming: upcoming,
		CreatedAt: time.UnixMilli(p.CreatedAt).UTC(), UpdatedAt: time.UnixMilli(p.UpdatedAt).UTC()}
}

// userPages lists the user's pages (oldest first) with their DTOs.
func (s *service) userPages(ctx context.Context, u *store.User) ([]PageDTO, int64, error) {
	max, err := MaxPages(ctx, s.st, u.TierID)
	if err != nil {
		return nil, 0, err
	}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT `+pageCols+` FROM booking_pages WHERE user_id = ? ORDER BY id`, u.ID)
	if err != nil {
		return nil, 0, err
	}
	var list []*page
	for rows.Next() {
		p, err := scanPage(rows)
		if err != nil {
			rows.Close()
			return nil, 0, err
		}
		list = append(list, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	upcoming, err := s.upcomingCounts(ctx, u.ID)
	if err != nil {
		return nil, 0, err
	}
	out := make([]PageDTO, 0, len(list))
	for i, p := range list {
		out = append(out, s.pageDTO(p, max >= 0 && int64(i) >= max, upcoming[p.ID]))
	}
	return out, max, nil
}

func (s *service) upcomingCounts(ctx context.Context, userID int64) (map[int64]int, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT page_id, count(*) FROM booking_bookings
		WHERE user_id = ? AND status = 'confirmed' AND end_at > ? GROUP BY page_id`, userID, s.now().UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// overLimit reports whether the page is beyond its owner's plan limit: the
// oldest pages count first.
func overLimit(ctx context.Context, st *store.Store, q queryer, p *page, tierID int64) (bool, error) {
	max, err := MaxPages(ctx, st, tierID)
	if err != nil || max < 0 {
		return false, err
	}
	var before int64
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM booking_pages WHERE user_id = ? AND id < ?`, p.UserID, p.ID).Scan(&before); err != nil {
		return false, err
	}
	return before >= max, nil
}

func (s *service) listPages(w http.ResponseWriter, r *http.Request) error {
	u := userOf(r)
	items, max, err := s.userPages(r.Context(), u)
	if err != nil {
		return err
	}
	paused, err := bouncePaused(r.Context(), s.st.Reader(), u.ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": items, "limit": map[string]int64{"max": max, "used": int64(len(items))},
		"bouncePaused": paused})
	return nil
}

func (s *service) onePage(ctx context.Context, u *store.User, id int64) (PageDTO, error) {
	items, _, err := s.userPages(ctx, u)
	if err != nil {
		return PageDTO{}, err
	}
	for _, p := range items {
		if p.ID == id {
			return p, nil
		}
	}
	return PageDTO{}, store.ErrNotFound
}

func (s *service) getPage(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	p, err := s.onePage(r.Context(), userOf(r), id)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, p)
	return nil
}

var (
	errSlugTaken = httpapi.Conflict("slug_taken", "This address is already taken. Choose another one.")
	errNoKey     = httpapi.Conflict("no_key", "Booking pages need the account's encryption key. Sign in on the web once to make it.")
)

func errPageLimit(max int64) error {
	return httpapi.Conflict("page_limit", fmt.Sprintf("Your plan includes %d booking page(s). Delete one or choose a larger plan.", max))
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed: booking_pages.slug")
}

func (s *service) createPage(w http.ResponseWriter, r *http.Request) error {
	u := userOf(r)
	var in PageInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	id, err := s.addPage(ctx, u, &in)
	if err != nil {
		return err
	}
	s.audit(r, "booking.page.create", id, map[string]any{"slug": in.Slug})
	p, err := s.onePage(ctx, u, id)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusCreated, p)
	return nil
}

// addPage creates a page of u after all the checks of POST
// /api/booking/pages (the fields, the spam scan, the account key, the
// plan's limit, slug holds and the daily page changes) and returns its id.
// The route and the admin CLI (Operator) both create pages through it.
func (s *service) addPage(ctx context.Context, u *store.User, in *PageInput) (int64, error) {
	if f := in.normalize(); f != nil {
		return 0, invalid(f)
	}
	if err := s.checkContent(ctx, u.ID, in); err != nil {
		return 0, err
	}
	if _, err := s.st.ActivePublicKey(ctx, u.ID); errors.Is(err, store.ErrNotFound) {
		return 0, errNoKey
	} else if err != nil {
		return 0, err
	}
	max, err := MaxPages(ctx, s.st, u.TierID)
	if err != nil {
		return 0, err
	}
	avail, _ := json.Marshal(in.Availability)
	cals, _ := json.Marshal(in.CalendarIDs)
	var id int64
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if max >= 0 {
			var n int64
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM booking_pages WHERE user_id = ?`, u.ID).Scan(&n); err != nil {
				return err
			}
			if n >= max {
				return errPageLimit(max)
			}
		}
		now := tx.Now()
		if blocked, err := slugBlocked(ctx, tx, in.Slug, u.ID, now); err != nil {
			return err
		} else if blocked {
			return errSlugTaken
		}
		if err := s.pageChange(ctx, tx, u.ID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO booking_pages (user_id, slug, title, description, duration_min, time_zone,
			availability, buffer_before_min, buffer_after_min, min_notice_hours, horizon_days, max_per_day, location,
			calendar_ids, freebusy, paused, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			u.ID, in.Slug, in.Title, in.Description, in.DurationMin, in.TimeZone, string(avail), in.BufferBeforeMin,
			in.BufferAfterMin, in.MinNoticeHours, in.HorizonDays, in.MaxPerDay, in.Location, string(cals), in.FreeBusy,
			in.Paused, now, now)
		if isUnique(err) {
			return errSlugTaken
		}
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}

func (s *service) updatePage(w http.ResponseWriter, r *http.Request) error {
	u := userOf(r)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in PageInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	if f := in.normalize(); f != nil {
		// A slug that became reserved later may stay as it is.
		if f["slug"] != "" && len(f) == 1 {
			if old, err := ownPage(ctx, s.st.Reader(), u.ID, id); err == nil && old.Slug == in.Slug {
				f = nil
			}
		}
		if f != nil {
			return invalid(f)
		}
	}
	if err := s.checkContent(ctx, u.ID, &in); err != nil {
		return err
	}
	avail, _ := json.Marshal(in.Availability)
	cals, _ := json.Marshal(in.CalendarIDs)
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		old, err := ownPage(ctx, tx, u.ID, id)
		if err != nil {
			return err
		}
		if old.Slug != in.Slug {
			if blocked, err := slugBlocked(ctx, tx, in.Slug, u.ID, tx.Now()); err != nil {
				return err
			} else if blocked {
				return errSlugTaken
			}
			// A rename holds the old slug for 30 days: counted like
			// creating a page, so renames cannot squat slugs.
			if err := s.pageChange(ctx, tx, u.ID); err != nil {
				return err
			}
			if err := holdSlug(ctx, tx, old.Slug, u.ID); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE booking_pages SET slug = ?, title = ?, description = ?, duration_min = ?,
			time_zone = ?, availability = ?, buffer_before_min = ?, buffer_after_min = ?, min_notice_hours = ?,
			horizon_days = ?, max_per_day = ?, location = ?, calendar_ids = ?, freebusy = ?, paused = ?, updated_at = ?
			WHERE id = ?`, in.Slug, in.Title, in.Description, in.DurationMin, in.TimeZone, string(avail), in.BufferBeforeMin,
			in.BufferAfterMin, in.MinNoticeHours, in.HorizonDays, in.MaxPerDay, in.Location, string(cals), in.FreeBusy,
			in.Paused, tx.Now(), id)
		if isUnique(err) {
			return errSlugTaken
		}
		if err != nil {
			return err
		}
		// Free/busy off, or other calendars: the uploaded times no longer
		// apply; the browser sends new ones.
		if !in.FreeBusy || !slices.Equal(old.CalendarIDs, in.CalendarIDs) {
			return clearBusyTx(ctx, tx, id)
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.audit(r, "booking.page.update", id, map[string]any{"slug": in.Slug, "paused": in.Paused, "freeBusy": in.FreeBusy})
	p, err := s.onePage(ctx, u, id)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, p)
	return nil
}

func clearBusyTx(ctx context.Context, tx *store.Tx, pageID int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM booking_busy WHERE page_id = ?`, pageID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE booking_pages SET busy_from = NULL, busy_until = NULL, busy_updated_at = NULL WHERE id = ?`, pageID)
	return err
}

// deletePage cancels the page's upcoming bookings (the visitors get the
// cancellation mail) and deletes it with everything it holds.
func (s *service) deletePage(w http.ResponseWriter, r *http.Request) error {
	u := userOf(r)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	p, err := ownPage(ctx, s.st.Reader(), u.ID, id)
	if err != nil {
		return err
	}
	// Counted first: a refused delete mails nobody.
	if err := s.st.Write(ctx, func(tx *store.Tx) error { return s.pageChange(ctx, tx, u.ID) }); err != nil {
		return err
	}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id FROM booking_bookings WHERE page_id = ? AND status = 'confirmed' AND end_at > ?`,
		id, s.now().UnixMilli())
	if err != nil {
		return err
	}
	var upcoming []int64
	for rows.Next() {
		var b int64
		if rows.Scan(&b) == nil {
			upcoming = append(upcoming, b)
		}
	}
	rows.Close()
	for _, b := range upcoming {
		if err := s.cancel(ctx, b, cancelByOwner); err != nil && !errors.Is(err, errAlreadyCancelled) {
			s.log.Warn("booking: cancel before deleting the page", "booking", b, "err", err)
		}
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM booking_pages WHERE id = ? AND user_id = ?`, id, u.ID); err != nil {
			return err
		}
		return holdSlug(ctx, tx, p.Slug, u.ID)
	})
	if err != nil {
		return err
	}
	s.audit(r, "booking.page.delete", id, map[string]any{"slug": p.Slug, "cancelled": len(upcoming)})
	httpapi.NoContent(w)
	return nil
}

// BusyInput is the body of PUT /api/booking/pages/{id}/busy: the busy times
// of the page's calendars within [from, until), start and end only.
type BusyInput struct {
	From      time.Time `json:"from"`
	Until     time.Time `json:"until"`
	Intervals []struct {
		Start time.Time `json:"start"`
		End   time.Time `json:"end"`
	} `json:"intervals"`
}

func (s *service) putBusy(w http.ResponseWriter, r *http.Request) error {
	u := userOf(r)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in BusyInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if in.From.IsZero() || !in.From.Before(in.Until) || in.Until.Sub(in.From) > MaxBusyRange {
		return invalid(map[string]string{"until": "invalid"})
	}
	if len(in.Intervals) > MaxBusyIntervls {
		return invalid(map[string]string{"intervals": "too_many"})
	}
	list := make([]Interval, 0, len(in.Intervals))
	for _, iv := range in.Intervals {
		if !iv.Start.Before(iv.End) {
			return invalid(map[string]string{"intervals": "invalid"})
		}
		// Only what falls into the window.
		st, en := iv.Start, iv.End
		if st.Before(in.From) {
			st = in.From
		}
		if en.After(in.Until) {
			en = in.Until
		}
		if st.Before(en) {
			list = append(list, Interval{st, en})
		}
	}
	list = MergeIntervals(list)
	if _, ok := s.a.Auth.Take(fmt.Sprintf("booking:busy:%d", u.ID), busyLimit); !ok {
		return &auth.RateLimitedError{RetryAfter: busyLimit.Window}
	}
	ctx := r.Context()
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		p, err := ownPage(ctx, tx, u.ID, id)
		if err != nil {
			return err
		}
		if !p.FreeBusy {
			return httpapi.Conflict("freebusy_off", "Free/busy is switched off for this page.")
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM booking_busy WHERE page_id = ?`, id); err != nil {
			return err
		}
		for _, iv := range list {
			if _, err := tx.ExecContext(ctx, `INSERT INTO booking_busy (page_id, start_at, end_at) VALUES (?, ?, ?)`,
				id, iv.Start.UnixMilli(), iv.End.UnixMilli()); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE booking_pages SET busy_from = ?, busy_until = ?, busy_updated_at = ? WHERE id = ?`,
			in.From.UnixMilli(), in.Until.UnixMilli(), tx.Now(), id)
		return err
	})
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]int{"count": len(list)})
	return nil
}

func (s *service) clearBusy(w http.ResponseWriter, r *http.Request) error {
	u := userOf(r)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if _, err := ownPage(ctx, tx, u.ID, id); err != nil {
			return err
		}
		return clearBusyTx(ctx, tx, id)
	})
	if err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}
