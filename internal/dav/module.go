// Package dav serves contacts (CardDAV, RFC 6352) and calendars (CalDAV,
// RFC 4791) on the HTTP listener, plus the JSON API behind the web app's
// Contacts page.
//
// URL layout (all owner-scoped: another user's id answers 404):
//
//	/.well-known/carddav, /.well-known/caldav   301 → /dav/ (RFC 6764, no auth)
//	/dav/                                        root: current-user-principal
//	/dav/principals/{uid}/                       principal: addressbook-home-set, calendar-home-set
//	/dav/addressbooks/{uid}/                     address book home (MKCOL creates more books)
//	/dav/addressbooks/{uid}/{book}/              address book, default "contacts"
//	/dav/addressbooks/{uid}/{book}/{name}.vcf    vCard
//	/dav/calendars/{uid}/                        calendar home (MKCALENDAR / extended MKCOL)
//	/dav/calendars/{uid}/{cal}/                  calendar, default "calendar" (VEVENT + VTODO)
//	/dav/calendars/{uid}/{cal}/{name}.ics        iCalendar object
//
// Methods: OPTIONS (no auth), PROPFIND (Depth 0/1), PROPPATCH (display name,
// description, Apple color/order on collections), REPORT (addressbook-query,
// addressbook-multiget, calendar-query, calendar-multiget, sync-collection
// per RFC 6578), GET/HEAD, PUT (If-Match / If-None-Match), DELETE, MKCOL,
// MKCALENDAR, MOVE (objects between the caller's collections of one kind).
// Every collection has a CTag (CS:getctag) and a sync token; objects have
// strong ETags (content hash). Query filtering uses go-webdav's matchers.
//
// Authentication: HTTP Basic with the account password or an app password,
// always through auth.Service.AuthenticateProtocol with protocol "dav" (so
// failed-attempt limits, suspended accounts and 2FA rules apply), then
// keyring.Service.Protocol unlocks the account's keys as for IMAP. Successful
// logins are cached for two minutes (keyed by a hash of the credentials, with
// the keyring in RAM) and re-checked against Store.AuthState on every
// request; a new auth epoch drops them. Credentials are only
// accepted over TLS (or behind a proxy that says X-Forwarded-Proto: https)
// unless the server runs in dev mode. Each user is limited to
// UPLANCEMAIL_DAV_RATE requests per minute (default 1200).
//
// Every user has a default address book "Contacts" and calendar "Calendar";
// when a user has none of a kind (new account, or all deleted) the default is
// created on the next access.
//
// Limits (environment): UPLANCEMAIL_DAV_MAX_OBJECT_BYTES (one vCard or
// iCalendar object, default 2 MiB), _MAX_USER_BYTES (all objects of a user,
// default 200 MiB; separate from the mail quota), _MAX_OBJECTS (per user,
// default 50000), _MAX_COLLECTIONS (per user and kind, default 50),
// _REQUIRE_TLS (1/0; default on in prod), _RATE (requests per user and
// minute).
//
// JSON API for the web app (cookie session, CSRF as usual):
//
//	GET    /api/contacts                ?q=&bookId=&cursor=&limit=  contacts sorted by name
//	GET    /api/contacts/{id}
//	POST   /api/contacts                {bookId?, fullName, givenName, familyName, emails[], phones[], ...}
//	PUT    /api/contacts/{id}           same fields; unknown vCard properties are kept
//	DELETE /api/contacts/{id}
//	GET    /api/contacts/books          address books with counts and their DAV URLs
//	POST   /api/contacts/books          {displayName}
//	PATCH  /api/contacts/books/{id}     {displayName}
//	DELETE /api/contacts/books/{id}
//	POST   /api/contacts/import         {bookId?, data: "<vCard text>"} → {created, updated, skipped}
//	GET    /api/contacts/export         ?bookId=  text/vcard attachment
//	GET    /api/contacts/dav            DAV URLs for "Connect your apps"
//
// Groups, photos, duplicates and merging: contacts_more.go. The Calendar
// page's API (/api/calendar/*): cal_api.go. Both go through the same
// putObject/deleteObject as CardDAV and CalDAV. What they do to a vCard or
// an iCalendar object (fields, editing, recurrences, VTIMEZONEs, .ics
// import and export) is in davcore, which the browser runs as WebAssembly
// (cmd/davcore-wasm).
//
// Sealed contacts and calendars (docs/E2EE.md, stage D): seal.go seals
// objects and collection names to the owner's key (instance setting
// "dav.seal" = "1"; off by default) and opens them with the keyring a DAV
// login unlocked; sealed_api.go is the web app's API for them
// (/api/dav/*, accounts with a key only); sealjob.go seals, while the
// setting is on, what keyed users stored before, in the background.
//
// Changes publish "dav.changed" (Data: {kind, collectionId}) on the bus.
// The table dav_emails feeds the webmail recipient autocomplete.
package dav

import (
	"context"
	"embed"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/events"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// EventChanged is published after any change to a user's DAV data.
const EventChanged events.Type = "dav.changed"

// Paths of the DAV tree.
const (
	Prefix          = "/dav"
	principalsPath  = Prefix + "/principals/"
	addressbookHome = Prefix + "/addressbooks/"
	calendarHome    = Prefix + "/calendars/"
)

// PrincipalPath is the principal URL path of a user.
func PrincipalPath(userID int64) string { return principalsPath + strconv.FormatInt(userID, 10) + "/" }

// AddressBookHomePath and CalendarHomePath are the users' home sets.
func AddressBookHomePath(userID int64) string {
	return addressbookHome + strconv.FormatInt(userID, 10) + "/"
}
func CalendarHomePath(userID int64) string { return calendarHome + strconv.FormatInt(userID, 10) + "/" }

type limits struct {
	maxObject      int64
	maxUserBytes   int64
	maxObjects     int64
	maxCollections int64
	ratePerMinute  int
	requireTLS     bool
}

type module struct {
	a      *app.App
	st     *store.Store
	log    *slog.Logger
	lim    limits
	creds  *credCache
	rate   *rateLimiter
	busy   *inFlight     // requests in progress per user
	big    chan struct{} // slots for large multistatus answers (xml.go)
	bigBy  *inFlight     // those slots held per user (at most one each)
	now    func() time.Time
	prunes time.Duration
	sealer *sealJob // seals what keyed users stored before "dav.seal" (sealjob.go)
}

// modules maps each running *app.App to its module (tests run several apps
// in one process).
var modules sync.Map

func init() {
	app.Register(app.Module{
		Name:       "dav",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			m := newModule(a)
			modules.Store(a, m)
			m.routes()
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			v, _ := modules.Load(a)
			m := v.(*module)
			a.Go("dav", func() error { m.pruneLoop(ctx); return nil })
			a.Go("dav-creds", func() error { m.credSweepLoop(ctx); return nil })
			a.Go("dav-seal", func() error { m.sealer.loop(ctx); return nil })
			return nil
		},
		Stop: func(ctx context.Context) error { return nil },
	})
}

func newModule(a *app.App) *module {
	env := func(k string) string { return strings.TrimSpace(a.Cfg.Getenv("UPLANCEMAIL_DAV_" + k)) }
	num := func(k string, def int64) int64 {
		if n, err := strconv.ParseInt(env(k), 10, 64); err == nil && n > 0 {
			return n
		}
		return def
	}
	m := &module{a: a, st: a.Store, log: a.Log.With("pkg", "dav"), now: time.Now, prunes: time.Hour}
	m.lim = limits{
		maxObject:      num("MAX_OBJECT_BYTES", 2<<20),
		maxUserBytes:   MaxUserBytes(a.Cfg.Getenv),
		maxObjects:     num("MAX_OBJECTS", 50000),
		maxCollections: num("MAX_COLLECTIONS", 50),
		ratePerMinute:  int(num("RATE", 1200)),
		requireTLS:     !a.Cfg.IsDev(),
	}
	switch strings.ToLower(env("REQUIRE_TLS")) {
	case "1", "true", "on":
		m.lim.requireTLS = true
	case "0", "false", "off":
		m.lim.requireTLS = false
	}
	m.creds = newCredCache(credTTL)
	m.rate = newRateLimiter(m.lim.ratePerMinute, time.Minute)
	m.busy = &inFlight{max: maxInFlight, n: make(map[int64]int)}
	m.big = make(chan struct{}, bigSlots)
	m.bigBy = &inFlight{max: 1, n: make(map[int64]int)}
	m.sealer = newSealJob(m)
	return m
}

// MaxUserBytes is the DAV storage limit per user
// (UPLANCEMAIL_DAV_MAX_USER_BYTES, default 200 MiB), read with getenv.
func MaxUserBytes(getenv func(string) string) int64 {
	if n, err := strconv.ParseInt(strings.TrimSpace(getenv("UPLANCEMAIL_DAV_MAX_USER_BYTES")), 10, 64); err == nil && n > 0 {
		return n
	}
	return 200 << 20
}

func (m *module) routes() {
	h := m.davHandler()
	api := m.a.API
	api.Handle("/dav/", h)
	api.Handle("/dav", h)
	api.Handle("/.well-known/carddav", h)
	api.Handle("/.well-known/caldav", h)

	api.User("GET /api/contacts", m.apiList)
	api.User("POST /api/contacts", m.apiCreate)
	api.User("GET /api/contacts/{id}", m.apiGet)
	api.User("PUT /api/contacts/{id}", m.apiUpdate)
	api.User("DELETE /api/contacts/{id}", m.apiDelete)
	api.User("GET /api/contacts/books", m.apiBooks)
	api.User("POST /api/contacts/books", m.apiCreateBook)
	api.User("PATCH /api/contacts/books/{id}", m.apiRenameBook)
	api.User("DELETE /api/contacts/books/{id}", m.apiDeleteBook)
	api.User("POST /api/contacts/import", m.apiImport)
	api.User("GET /api/contacts/export", m.apiExport)
	api.User("GET /api/contacts/dav", m.apiDAVInfo)
	api.User("GET /api/contacts/groups", m.apiGroups)
	api.User("GET /api/contacts/duplicates", m.apiDuplicates)
	api.User("POST /api/contacts/merge", m.apiMerge)
	api.User("GET /api/contacts/photo/{id}", m.apiPhoto)
	api.User("PUT /api/contacts/photo/{id}", m.apiSetPhoto)
	api.User("DELETE /api/contacts/photo/{id}", m.apiDeletePhoto)

	api.User("GET /api/calendar/calendars", m.apiCalendars)
	api.User("POST /api/calendar/calendars", m.apiCreateCalendar)
	api.User("PATCH /api/calendar/calendars/{id}", m.apiUpdateCalendar)
	api.User("DELETE /api/calendar/calendars/{id}", m.apiDeleteCalendar)
	api.User("GET /api/calendar/events", m.apiEvents)
	api.User("POST /api/calendar/events", m.apiCreateEvent)
	api.User("PUT /api/calendar/events/{id}", m.apiUpdateEvent)
	api.User("DELETE /api/calendar/events/{id}", m.apiDeleteEvent)
	api.User("GET /api/calendar/calendars/{id}/export", m.apiExportCalendar)
	api.User("GET /api/calendar/events/{id}/export", m.apiExportEvent)
	api.User("POST /api/calendar/import", m.apiImportCalendar)

	m.sealedRoutes()
}

// tombstoneTTL is how long deletions are remembered for sync-collection.
const tombstoneTTL = 90 * 24 * time.Hour

// A cached DAV login (with the keyring it unlocked) lives credTTL from the
// login and is swept every credSweep, so an unlocked key leaves memory at
// most two minutes after the last request, also when the app never comes
// back (the privacy policy and the whitepaper promise that).
const (
	credTTL   = 105 * time.Second
	credSweep = 15 * time.Second
)

// credSweepLoop drops expired cached logins (and their keyrings).
func (m *module) credSweepLoop(ctx context.Context) {
	t := time.NewTicker(credSweep)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.creds.sweep(m.now())
		}
	}
}

func (m *module) pruneLoop(ctx context.Context) {
	t := time.NewTicker(m.prunes)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := m.pruneTombstones(ctx); err != nil && ctx.Err() == nil {
				m.log.Warn("pruning tombstones", "err", err)
			}
			m.creds.sweep(m.now())
		}
	}
}
