// Package booking is booking pages ("Terminbuchung"): an account publishes
// <PUBLIC_URL>/book/<slug> with its weekly availability, visitors pick a free
// slot without signing in, and both sides get mail. Owner: the booking
// feature, with web/src/features/booking (/settings/booking, /book/*).
//
// Routes:
//
//	GET    /api/booking/pages                    user: {items: [PageDTO], limit: {max, used}}
//	POST   /api/booking/pages                    user: PageInput → 201 PageDTO (409 slug_taken, page_limit, no_key)
//	GET    /api/booking/pages/{id}               user: PageDTO
//	PUT    /api/booking/pages/{id}               user: PageInput → PageDTO
//	DELETE /api/booking/pages/{id}               user: 204; upcoming bookings are cancelled (the visitors get mail)
//	PUT    /api/booking/pages/{id}/busy          user: BusyInput → {count}: the browser's free/busy upload
//	DELETE /api/booking/pages/{id}/busy          user: 204, forgets the uploaded busy times
//	GET    /api/booking/bookings                 user: {items: [BookingDTO]} (?pageId, ?pending=1: not yet in the calendar)
//	POST   /api/booking/bookings/{id}/cancel     user: 204, mail to the visitor and a notice to the owner
//	POST   /api/booking/bookings/{id}/added      user: 204, the owner put it into their calendar
//	GET    /api/public/booking/{slug}            public: PublicPage (404 unless the owner is active)
//	GET    /api/public/booking/{slug}/slots      public: ?from&to (RFC 3339, at most 42 days) → {slots: [time]}
//	POST   /api/public/booking/{slug}/book       public: BookInput → 201 BookedDTO
//	POST   /api/public/booking/cancel/info       public: {token} → CancelInfo
//	POST   /api/public/booking/cancel            public: {token} → CancelInfo (409 too_late)
//
// Zero-access (docs/E2EE.md "Booking pages"). Calendars are sealed, so the
// server cannot see when the owner is busy. With free/busy switched on for a
// page, the owner's browser uploads only start and end of the busy times of
// the calendars chosen for it (booking_busy), for the bookable window, when
// it opens the calendar or the booking settings, after calendar changes and
// after unlocking; without an upload the page avoids only its own bookings.
// What a visitor types (name, address, note) is sealed to the owner's key
// before anything is written (booking_bookings.details, store.ActivePublicKey,
// like mail on arrival); the owner's browser opens it. The visitor's address
// is kept readable as well, but only until the slot is over or cancelled
// (worker.go), for the confirmation, reminder and cancellation mails. The
// owner's notices are sealed into their inbox like delivered mail.
//
// Mail to visitors (mail.go) comes from noreply@<system domain>, has a
// fixed text (page title, time, location, cancel link: nothing a visitor
// typed), and counts against the owner's sending limits (KindSystem on
// behalf of the owner): the form cannot become a relay. The form needs the
// sign-up's human check (accounts.HumanCheck) and is limited in memory per
// client network and per recipient address, per page and day (stored
// bookings), and in all per hour; see limits below. Pages of accounts that
// are not active answer 404; a page beyond the plan's limit (after a
// downgrade) takes no bookings.
//
// Plan limit: booking pages per tier in booking_tier_limits (-1 =
// unlimited; /admin/tiers), tiers without a row the instance setting
// booking.max_pages (default 1). Migration 0001 gives business 10 and
// business_pro unlimited.
//
// Instance settings (numbers; anything else = the default):
//
//	booking.max_pages          1    pages of a tier without its own limit
//	booking.client_per_hour    10   booking attempts per client network
//	booking.rcpt_per_day       3    bookings per visitor address
//	booking.page_per_day       20   bookings made on one page in 24 hours
//	booking.per_hour           200  bookings in all
package booking

import (
	"context"
	"embed"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/accounts"
	"uplancemail/internal/app"
	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// In-memory limits (never stored).
var (
	publicLimit = auth.Limit{Max: 120, Window: time.Minute} // page and slot reads per client
	cancelLimit = auth.Limit{Max: 20, Window: time.Hour}    // cancel-link uses per client
	busyLimit   = auth.Limit{Max: 120, Window: time.Hour}   // free/busy uploads per account
)

// Setting names and defaults (see the package comment).
const (
	SettingMaxPages      = "booking.max_pages"
	SettingClientPerHour = "booking.client_per_hour"
	SettingRcptPerDay    = "booking.rcpt_per_day"
	SettingPagePerDay    = "booking.page_per_day"
	SettingPerHour       = "booking.per_hour"

	DefaultMaxPages      = 1
	defaultClientPerHour = 10
	defaultRcptPerDay    = 3
	defaultPagePerDay    = 20
	defaultPerHour       = 200
)

func init() {
	var s *service
	var cancel context.CancelFunc
	app.Register(app.Module{
		Name:       "booking",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			s = newService(a)
			current = s
			s.routes()
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			ctx, cancel = context.WithCancel(ctx)
			a.Go("booking-worker", func() error { s.runWorker(ctx); return nil })
			return nil
		},
		Stop: func(context.Context) error {
			if cancel != nil {
				cancel()
			}
			return nil
		},
	})
}

// current is the running service (one per process; tests start one at a time).
var current *service

type service struct {
	a     *app.App
	st    *store.Store
	log   *slog.Logger
	human *accounts.HumanCheck
	now   func() time.Time
}

func newService(a *app.App) *service {
	log := a.Log.With("pkg", "booking")
	return &service{a: a, st: a.Store, log: log, human: accounts.NewHumanCheck(a, log), now: time.Now}
}

func (s *service) routes() {
	api := s.a.API
	api.User("GET /api/booking/pages", s.listPages)
	api.User("POST /api/booking/pages", s.createPage)
	api.User("GET /api/booking/pages/{id}", s.getPage)
	api.User("PUT /api/booking/pages/{id}", s.updatePage)
	api.User("DELETE /api/booking/pages/{id}", s.deletePage)
	api.User("PUT /api/booking/pages/{id}/busy", s.putBusy)
	api.User("DELETE /api/booking/pages/{id}/busy", s.clearBusy)
	api.User("GET /api/booking/bookings", s.listBookings)
	api.User("POST /api/booking/bookings/{id}/cancel", s.ownerCancel)
	api.User("POST /api/booking/bookings/{id}/added", s.markAdded)
	api.Public("GET /api/public/booking/{slug}", s.publicPage)
	api.Public("GET /api/public/booking/{slug}/slots", s.publicSlots)
	api.Public("POST /api/public/booking/{slug}/book", s.book)
	api.Public("POST /api/public/booking/cancel/info", s.cancelInfo)
	api.Public("POST /api/public/booking/cancel", s.visitorCancel)
}

// setting is a positive instance setting, else def.
func (s *service) setting(ctx context.Context, key string, def int) int {
	if v, ok, err := s.st.GetSetting(ctx, key); err == nil && ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// take takes one from a memory bucket of the client's network.
func (s *service) takeClient(r *http.Request, what string, l auth.Limit) (func(), error) {
	undo, ok := s.a.Auth.Take("booking:"+what+":"+auth.ClientKey(s.a.API.ClientIP(r)), l)
	if !ok {
		return nil, &auth.RateLimitedError{RetryAfter: l.Window}
	}
	return undo, nil
}

func userOf(r *http.Request) *store.User { return httpapi.UserFrom(r.Context()) }

// audit records an owner action: ids and slug only, never what a visitor
// wrote.
func (s *service) audit(r *http.Request, action string, id int64, detail map[string]any) {
	e := store.AuditEntry{Actor: "web", Action: action, Target: "booking:" + strconv.FormatInt(id, 10), Detail: detail}
	if u := userOf(r); u != nil {
		e.UserID = u.ID
	}
	if err := s.st.Audit(r.Context(), e); err != nil {
		s.log.Warn("booking: audit", "err", err)
	}
}
