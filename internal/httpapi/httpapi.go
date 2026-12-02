// Package httpapi is the shared HTTP layer: one mux on which every feature
// package registers its own routes, plus the common conventions (session
// auth, CSRF, JSON in/out, error format) and the embedded web UI.
//
// A feature registers routes from its module's Init function (a.API is the
// *Server; patterns are net/http ServeMux patterns):
//
//	api.User("GET /api/drafts", h.list)        // needs a session
//	api.User("POST /api/drafts", h.create)     // ... and the X-CSRF-Token header
//	api.Admin("GET /api/admin/queue", h.queue) // needs an admin session
//	api.Public("POST /api/signup", h.signup)   // no session
//
// Conventions every route follows:
//
//   - Handlers are HandlerFuncs: they return an error instead of writing
//     failures themselves. WriteError renders {"error":{"code","message"}}.
//   - Bodies are JSON in (Decode) and out (JSON); 204 for "done" (NoContent).
//   - Lists are Page[T] envelopes driven by PageParams / NewPage.
//   - The user comes from UserFrom(r.Context()); never from the request body.
//   - Server push is the SSE stream at GET /api/events (see sse.go).
//
// Route ownership: /api/auth/*, /api/me, /api/events and /api/health belong
// to the core. Feature packages use their own prefixes (see
// docs/ARCHITECTURE.md) so patterns never collide.
package httpapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/config"
	"uplancemail/internal/crypt"
	"uplancemail/internal/events"
	"uplancemail/internal/keyring"
	"uplancemail/internal/logip"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

const (
	// SessionCookie holds the opaque session token (HttpOnly) while cookies
	// are not Secure (development over plain http).
	SessionCookie = "um_session"
	// SessionCookieSecure is its name with Secure cookies (production, the
	// onion service: Tor Browser treats .onion as a secure context). The
	// __Host- prefix makes browsers accept the cookie only when this very host
	// set it (Secure, Path=/, no Domain), so a page on a sibling host such as
	// pay.uplance.email cannot plant one for the mail app ("cookie tossing").
	// The plain name is never read then: everyone signs in once after the
	// switch, which is the only way to be sure a cookie was not tossed.
	SessionCookieSecure = "__Host-" + SessionCookie
	// CSRFHeader must carry the session's CSRF token on every state-changing
	// request made with cookie authentication.
	CSRFHeader = "X-CSRF-Token"
	// MaxJSONBody bounds request bodies read by Decode.
	MaxJSONBody = 1 << 20
)

// HandlerFunc is an http.HandlerFunc that may fail.
type HandlerFunc func(w http.ResponseWriter, r *http.Request) error

// Options wires a Server.
type Options struct {
	Config *config.Config
	Store  *store.Store
	Auth   *auth.Service
	Keys   *keyring.Service // zero-access storage: the session's keyring (may be nil: no decryption)
	Bus    *events.Bus      // source of the /api/events stream; may be nil (endpoint answers 503)
	Logger *slog.Logger
	WebFS  fs.FS // built SPA (index.html at the root); may be empty
}

// Server owns the mux. Register all routes before calling Handler.
type Server struct {
	cfg  *config.Config
	st   *store.Store
	auth *auth.Service
	keys *keyring.Service
	bus  *events.Bus
	log  *slog.Logger
	mux  *http.ServeMux
	web  fs.FS

	once    sync.Once
	handler http.Handler

	closing   chan struct{} // closed by CloseStreams
	closeOnce sync.Once

	streamsMu sync.Mutex
	streams   map[int64][]*eventStreamSlot // open /api/events streams per user, oldest first

	cspReports cspLimiter // POST /api/csp-report (cspreport.go)

	routesMu    sync.Mutex
	routes      []Route
	crossOrigin []string                // AllowCrossOrigin patterns
	hosts       map[string]http.Handler // HandleHost: whole hosts served by another handler

	// accountTag: the opaque push tag of an account (SetAccountTag, accounts.go).
	accountTag func(ctx context.Context, userID int64) string

	// The captcha in the app's CSP (SetCaptcha): the origin the sign-up page
	// may frame, or (development only) Turnstile's script inline.
	captchaFrame  string
	captchaInline bool
}

// SetCaptcha tells the app's CSP about the sign-up captcha
// (internal/accounts/captcha.go): frameOrigin is the captcha's own origin,
// which the app may frame; inline allows Turnstile's script and frames in
// the app itself (development without a captcha origin). Call it in Init.
func (s *Server) SetCaptcha(frameOrigin string, inline bool) {
	s.routesMu.Lock()
	s.captchaFrame, s.captchaInline = frameOrigin, inline
	s.routesMu.Unlock()
}

// CloseStreams ends all long-lived responses (the SSE streams) so that a
// graceful http.Server.Shutdown is not held up by them. Ordinary requests
// are unaffected and finish normally. The app registers it with
// http.Server.RegisterOnShutdown.
func (s *Server) CloseStreams() {
	s.closeOnce.Do(func() { close(s.closing) })
}

// Closing is closed when the server is shutting down. Handlers that keep a
// response open (EventStream users) must return when it is.
func (s *Server) Closing() <-chan struct{} { return s.closing }

// New creates the server and registers the core routes.
func New(o Options) *Server {
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	s := &Server{cfg: o.Config, st: o.Store, auth: o.Auth, keys: o.Keys, bus: o.Bus, log: o.Logger, mux: http.NewServeMux(), web: o.WebFS,
		closing: make(chan struct{}), streams: make(map[int64][]*eventStreamSlot)}
	s.registerCore()
	return s
}

// ---------------------------------------------------------------- registration

// Public registers a route that needs no session. If a valid session cookie
// is present the user is still available via UserFrom.
//
// Public state-changing routes are protected against cross-site requests by
// the global cross-origin check and by Decode insisting on a JSON body.
func (s *Server) Public(pattern string, h HandlerFunc) {
	s.register(pattern, h, levelPublic)
}

// User registers a route that requires a logged-in user. For methods other
// than GET/HEAD/OPTIONS the CSRFHeader must match the session.
func (s *Server) User(pattern string, h HandlerFunc) {
	s.register(pattern, h, levelUser)
}

// Admin registers a route for admin and owner (Staff with store.PermAdmin).
func (s *Server) Admin(pattern string, h HandlerFunc) {
	s.Staff(store.PermAdmin, pattern, h)
}

// Staff registers a route for the staff roles that have perm
// (store/staff.go). Like User routes it needs the CSRF header; and while
// "auth.require_2fa_admins" is on, every staff member needs two-factor
// authentication for it (403 admin_2fa_required).
func (s *Server) Staff(perm store.Perm, pattern string, h HandlerFunc) {
	s.register(pattern, h, levelStaff, perm)
}

func (s *Server) register(pattern string, h HandlerFunc, lvl level, perm ...store.Perm) {
	var p store.Perm
	if len(perm) > 0 {
		p = perm[0]
	}
	s.routesMu.Lock()
	s.routes = append(s.routes, Route{Pattern: pattern, Level: lvl.String(), Perm: p.String()})
	s.routesMu.Unlock()
	s.mux.Handle(pattern, s.wrap(pattern, h, lvl, p))
}

// Route is a registered Public, User or Staff route.
type Route struct {
	Pattern string // as registered, e.g. "GET /api/drafts/{id}"
	Level   string // "public", "user" or "staff"
	Perm    string // for staff routes: store.Perm ("admin", "moderate", …), else "none"
}

// Routes lists the routes registered with Public, User and Admin, in order
// (for tests that must cover every route, such as the restricted state).
func (s *Server) Routes() []Route {
	s.routesMu.Lock()
	defer s.routesMu.Unlock()
	return append([]Route(nil), s.routes...)
}

// ---------------------------------------------------------------- password change required

// ErrPasswordChangeRequired answers every route a session may not use while
// its account is in "password change required" (a reset by someone else,
// docs/E2EE.md).
var ErrPasswordChangeRequired = &Error{Status: http.StatusForbidden, Code: "password_change_required",
	Message: "Your password was reset by an administrator. Set your own password first."}

// passwordChangeRoutes is everything a session may use while its account is
// in "password change required" (store.User.PasswordChangeRequired): who is
// signed in, what the password change needs (the key material; the prelogin
// is public anyway), the password change itself (with the new account key
// made in the browser when the active one is by_other) and signing out.
// Every other route answers ErrPasswordChangeRequired (User and Admin
// routes) or sees no session at all (Public routes), whatever its module:
// the check is here, for every route, so a new route is covered without
// anyone thinking of it. Keep this list short; TestPasswordChangeRequired*
// (internal/e2e) walks every registered route against it.
var passwordChangeRoutes = map[string]bool{
	"GET /api/me":             true,
	"GET /api/session":        true,
	"GET /api/keys/slots":     true,
	"POST /api/auth/password": true,
	"POST /api/auth/prelogin": true,
	"POST /api/auth/logout":   true,
}

// PasswordChangeAllowed reports whether pattern is on the short list above.
func PasswordChangeAllowed(pattern string) bool { return passwordChangeRoutes[pattern] }

// Handle registers a raw handler without any auth (health checks, ACME
// challenges). Prefer Public/User/Admin for API routes.
func (s *Server) Handle(pattern string, h http.Handler) { s.mux.Handle(pattern, h) }

// AllowCrossOrigin exempts a raw route (Handle) from the cross-origin check
// of unsafe methods. Only for requests that carry their own authority in the
// URL (an RFC 8058 one-click unsubscribe token) and read no session: a route
// that uses the session cookie must never be listed. Call it in Init.
func (s *Server) AllowCrossOrigin(pattern string) {
	s.routesMu.Lock()
	s.crossOrigin = append(s.crossOrigin, pattern)
	s.routesMu.Unlock()
}

// HandleHost serves every request whose Host is host (case-insensitive,
// any port) with h alone: none of the app's routes, session handling,
// security headers or cross-origin checks apply there, and the app is not
// reachable on that host at all. For a separate origin with its own,
// different policy (internal/billing's payment pages, which load Stripe.js:
// it must never share an origin with the mail app). ACME HTTP-01 challenges
// (/.well-known/acme-challenge/) still go to the app, so the host's
// certificate can be issued. Call it in Init.
func (s *Server) HandleHost(host string, h http.Handler) {
	s.routesMu.Lock()
	if s.hosts == nil {
		s.hosts = map[string]http.Handler{}
	}
	s.hosts[strings.ToLower(strings.TrimSuffix(host, "."))] = h
	s.routesMu.Unlock()
}

// hostOf is the request's host name without port, lowercased.
func hostOf(r *http.Request) string {
	h := r.Host
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

type level int

const (
	levelPublic level = iota
	levelUser
	levelStaff
)

func (l level) String() string {
	switch l {
	case levelUser:
		return "user"
	case levelStaff:
		return "staff"
	}
	return "public"
}

type ctxKey int

const (
	userKey ctxKey = iota
	sessionKey
	adminKey
	cookieKey
	staffKey
	slotKey
)

// SessionToken returns the session cookie value the request acts with (its
// account slot's, accounts.go), for binding a mailbox unlock to the session
// (keyring.Service.BindSession), or "".
func SessionToken(ctx context.Context) string {
	t, _ := ctx.Value(cookieKey).(string)
	return t
}

// Keys is the keyring service (nil in setups without zero-access storage).
func (s *Server) Keys() *keyring.Service { return s.keys }

// UserFrom returns the authenticated user, or nil on a Public route without
// a session.
func UserFrom(ctx context.Context) *store.User {
	u, _ := ctx.Value(userKey).(*store.User)
	return u
}

// IsAdministrator reports whether the signed-in user is an administrator,
// also while "auth.require_2fa_admins" keeps them out of administrator
// rights (UserFrom(ctx).IsAdmin is false then). For telling the user what
// they are and for rules that bind administrators; never for granting
// anything.
func IsAdministrator(ctx context.Context) bool {
	is, _ := ctx.Value(adminKey).(bool)
	return is
}

// StaffRoleOf is the signed-in user's staff role as stored, also while the
// two-factor rule keeps them out of it (UserFrom(ctx).StaffRole is "" then).
// For telling the user what they are; never for granting anything.
func StaffRoleOf(ctx context.Context) string {
	r, _ := ctx.Value(staffKey).(string)
	return r
}

// SessionFrom returns the current web session, or nil.
func SessionFrom(ctx context.Context) *store.Session {
	s, _ := ctx.Value(sessionKey).(*store.Session)
	return s
}

func (s *Server) wrap(pattern string, h HandlerFunc, lvl level, perm store.Perm) http.Handler {
	allowed := passwordChangeRoutes[pattern]
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		var user *store.User
		var sess *store.Session
		var cookie string
		// The account slot the request acts as (accounts.go): it picks the
		// session cookie, and with it the user, the CSRF token and the keyring.
		slot, explicit, err := requestSlot(r)
		if err != nil {
			s.WriteError(w, r, err)
			return
		}
		w.Header().Set(AccountHeader, strconv.Itoa(slot))
		// One URL answers for several accounts: a cached answer is the slot's only.
		w.Header().Add("Vary", AccountHeader)
		ctx = context.WithValue(ctx, slotKey, slot)
		r = r.WithContext(ctx)
		s.dropLegacyCookie(w, r)
		if tok := s.slotToken(r, slot); tok != "" {
			u, ss, err := s.auth.Session(ctx, tok)
			switch {
			case err == nil:
				user, sess, cookie = u, ss, tok
			case !errors.Is(err, auth.ErrNoSession):
				s.WriteError(w, r, err)
				return
			}
		}
		if user != nil && user.PasswordChangeRequired() && !allowed {
			// A reset by someone else (docs/E2EE.md): until the user set
			// their own password, the session opens nothing else, whoever
			// holds it, administrators included.
			if lvl == levelPublic {
				user, sess, cookie = nil, nil, "" // as if signed out
			} else {
				s.WriteError(w, r, ErrPasswordChangeRequired)
				return
			}
		}
		if lvl >= levelUser {
			if user == nil {
				s.WriteError(w, r, ErrUnauthorized)
				return
			}
			if !safeMethod(r.Method) &&
				subtle.ConstantTimeCompare([]byte(r.Header.Get(CSRFHeader)), []byte(sess.CSRFToken)) != 1 {
				s.WriteError(w, r, &Error{Status: http.StatusForbidden, Code: "csrf", Message: "Missing or invalid " + CSRFHeader + " header"})
				return
			}
			if lvl == levelStaff {
				// Team pages act only as the account the request names: with
				// several accounts in this browser, never as slot 0 by default
				// (a download link or a script that left the account out).
				if !explicit && s.signedInSlots(r) > 1 {
					s.WriteError(w, r, errAccountNotSelected)
					return
				}
				if !user.Can(perm) {
					s.WriteError(w, r, ErrForbidden)
					return
				}
				// Instance setting "auth.require_2fa_admins": staff without
				// two-factor authentication are kept out of staff routes.
				if err := s.auth.AdminAccess(ctx, user); err != nil {
					s.WriteError(w, r, err)
					return
				}
			}
		}
		if user != nil {
			admin, role := user.IsAdmin, user.StaffRole
			if user.IsStaff() && lvl != levelStaff && !explicit && s.signedInSlots(r) > 1 {
				// Several accounts in this browser and the request names none
				// (a link, a script): many User routes give staff more (any
				// domain, backups, diagnostics), so here staff are ordinary
				// users, as team routes refuse such a request (accounts.go).
				plain := *user
				plain.IsAdmin, plain.StaffRole = false, store.RoleNone
				user = &plain
			} else if user.IsStaff() && lvl != levelStaff {
				// "auth.require_2fa_admins" also holds outside the Staff routes:
				// many User routes give staff more (administrators every domain
				// and its mailboxes, backups, diagnostics; support the desk) by
				// looking at UserFrom(ctx).IsAdmin or .Can. Staff without
				// two-factor authentication are ordinary users there until
				// they enroll.
				switch err := s.auth.AdminAccess(ctx, user); {
				case errors.Is(err, auth.ErrAdminMFARequired):
					plain := *user
					plain.IsAdmin, plain.StaffRole = false, store.RoleNone
					user = &plain
				case err != nil:
					s.WriteError(w, r, err)
					return
				}
			}
			ctx = context.WithValue(context.WithValue(context.WithValue(ctx, userKey, user), sessionKey, sess), adminKey, admin)
			ctx = context.WithValue(ctx, staffKey, role)
			ctx = context.WithValue(ctx, cookieKey, cookie)
			// Zero-access storage (docs/E2EE.md): the keyring this session
			// unlocked, so the handlers' store calls can decrypt. Without one
			// sealed mail answers crypt.ErrLocked (HTTP 423).
			if s.keys != nil {
				kr, err := s.keys.Session(ctx, user.ID, sess.ID, cookie)
				if err != nil {
					s.log.Warn("session keyring unavailable", "user", user.ID, "err", err)
				}
				ctx = crypt.WithKeyring(ctx, kr)
			}
			r = r.WithContext(ctx)
		}
		if err := h(w, r); err != nil {
			s.WriteError(w, r, err)
		}
	})
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// ---------------------------------------------------------------- errors

// Error is an API error. Every failed request is answered with
//
//	{"error": {"code": "<machine code>", "message": "<for humans>", "fields": {...}}}
type Error struct {
	Status  int               `json:"-"`
	Code    string            `json:"code"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields,omitempty"` // per-field validation messages
	// FieldCodes are machine-readable codes for some of Fields (e.g.
	// "password_common"): the app shows its own words, in the user's
	// language, for a code it knows, else the English message.
	FieldCodes map[string]string `json:"fieldCodes,omitempty"`

	RetryAfter time.Duration `json:"-"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

var (
	ErrUnauthorized = &Error{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "Sign in required"}
	ErrForbidden    = &Error{Status: http.StatusForbidden, Code: "forbidden", Message: "Not allowed"}
	ErrNotFound     = &Error{Status: http.StatusNotFound, Code: "not_found", Message: "Not found"}
)

// BadRequest builds a 400 with a specific code, e.g. BadRequest("invalid_email", "...").
func BadRequest(code, message string) *Error {
	return &Error{Status: http.StatusBadRequest, Code: code, Message: message}
}

// Invalid builds a 422 carrying per-field messages.
func Invalid(fields map[string]string) *Error {
	return &Error{Status: http.StatusUnprocessableEntity, Code: "validation_failed", Message: "Some fields are invalid", Fields: fields}
}

// Forbidden builds a 403 with a specific code.
func Forbidden(code, message string) *Error {
	return &Error{Status: http.StatusForbidden, Code: code, Message: message}
}

// WithCodes adds FieldCodes to a validation error (Invalid); empty codes are left out.
func (e *Error) WithCodes(codes map[string]string) *Error {
	for f, c := range codes {
		if c == "" {
			continue
		}
		if e.FieldCodes == nil {
			e.FieldCodes = map[string]string{}
		}
		e.FieldCodes[f] = c
	}
	return e
}

// PasswordCode is the field code of a new password the policy refused
// ("password_too_short", "password_common", ...), or "".
func PasswordCode(err error) string {
	var w *auth.WeakPasswordError
	if errors.As(err, &w) {
		return "password_" + w.Problem
	}
	return ""
}

// InvalidPassword is a 422 for a refused new password in field, with its code.
func InvalidPassword(field string, err error) *Error {
	return Invalid(map[string]string{field: err.Error()}).WithCodes(map[string]string{field: PasswordCode(err)})
}

// Conflict builds a 409.
func Conflict(code, message string) *Error {
	return &Error{Status: http.StatusConflict, Code: code, Message: message}
}

func trimPkg(err error) string {
	msg := err.Error()
	for _, p := range []string{"store: ", "auth: "} {
		msg = strings.ReplaceAll(msg, p, "")
	}
	return msg
}

// toError maps any error to an API error. Unknown errors become an opaque 500.
func toError(err error) *Error {
	var e *Error
	var rl *auth.RateLimitedError
	var tooBig *http.MaxBytesError
	var lim *submit.LimitError
	var rcpt *submit.RecipientError
	switch {
	case errors.As(err, &e):
		return e
	case errors.As(err, &lim):
		return &Error{Status: http.StatusTooManyRequests, Code: "send_limit", Message: "Sending limit reached", RetryAfter: lim.RetryAfter}
	case errors.As(err, &rcpt):
		code := rcpt.Code
		if code == "" {
			code = "invalid_recipient"
		}
		return &Error{Status: http.StatusUnprocessableEntity, Code: code, Message: "Cannot send to " + rcpt.Rcpt + ": " + rcpt.Reason,
			Fields: map[string]string{"to": rcpt.Reason}}
	case errors.Is(err, submit.ErrSenderRefused):
		return &Error{Status: http.StatusForbidden, Code: "sender_not_allowed", Message: "You cannot send from this address"}
	case errors.Is(err, submit.ErrNoRecipients):
		return BadRequest("no_recipients", "At least one recipient is required")
	case errors.Is(err, submit.ErrUnavailable):
		return &Error{Status: http.StatusServiceUnavailable, Code: "sending_unavailable", Message: "Sending mail is temporarily unavailable"}
	case errors.As(err, &rl):
		return &Error{Status: http.StatusTooManyRequests, Code: "rate_limited", Message: "Too many attempts, try again later", RetryAfter: rl.RetryAfter}
	case errors.As(err, &tooBig):
		return &Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large", Message: "Request body too large"}
	case errors.Is(err, auth.ErrInvalidCredentials):
		return &Error{Status: http.StatusUnauthorized, Code: "invalid_credentials", Message: "Wrong email or password"}
	case errors.Is(err, auth.ErrPasswordRequired):
		return &Error{Status: http.StatusConflict, Code: "password_required", Message: "Sign in once more with your password"}
	case errors.Is(err, auth.ErrEmailLoginDisabled):
		return &Error{Status: http.StatusBadRequest, Code: "email_login_disabled",
			Message: "Sign in with your account number. Your email address only works in mail apps."}
	case errors.Is(err, auth.ErrAdminMFARequired):
		return &Error{Status: http.StatusForbidden, Code: "admin_2fa_required",
			Message: "Team members must turn on two-factor authentication first: Settings, Password & security."}
	case errors.Is(err, auth.ErrNoSession):
		return ErrUnauthorized
	case errors.Is(err, auth.ErrWeakPassword):
		return BadRequest("weak_password", err.Error())
	case errors.Is(err, crypt.ErrLocked):
		// The mail is sealed and this session holds no key for it
		// (docs/E2EE.md): the web app asks for the password (POST /api/keys/unlock).
		return &Error{Status: http.StatusLocked, Code: "mailbox_locked", Message: "Your mailbox is locked. Enter your password to unlock it."}
	case errors.Is(err, store.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, store.ErrExists):
		return Conflict("already_exists", trimPkg(err))
	case errors.Is(err, store.ErrInvalid):
		return BadRequest("invalid", trimPkg(err))
	case errors.Is(err, store.ErrQuotaExceeded):
		return &Error{Status: http.StatusInsufficientStorage, Code: "quota_exceeded", Message: "Mailbox quota exceeded"}
	case errors.Is(err, store.ErrTooLarge):
		return &Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large", Message: "Message too large"}
	}
	return nil
}

// WriteError renders err in the standard error format. Known error types
// (httpapi.Error, store / auth / submit sentinels) map to 4xx; anything else
// is logged and reported as an opaque 500. Feature packages return *Error
// (BadRequest, Invalid, Conflict, ...) for their own failure cases.
func (s *Server) WriteError(w http.ResponseWriter, r *http.Request, err error) {
	e := toError(err)
	if e == nil {
		if errors.Is(err, context.Canceled) && r.Context().Err() != nil {
			return // client went away
		}
		s.log.Error("request failed", "method", r.Method, "path", LogPath(r.URL.Path), "err", err)
		e = &Error{Status: http.StatusInternalServerError, Code: "internal", Message: "Internal server error"}
	}
	if e.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(e.RetryAfter.Seconds())))
	}
	JSON(w, e.Status, map[string]any{"error": e})
}

// ---------------------------------------------------------------- JSON helpers

// JSON writes v as the response body.
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

// NoContent writes a 204.
func NoContent(w http.ResponseWriter) { w.WriteHeader(http.StatusNoContent) }

// Decode reads a JSON request body into v. It requires
// Content-Type: application/json (which also makes cross-site form posts
// impossible) and limits the body to MaxJSONBody.
func Decode(w http.ResponseWriter, r *http.Request, v any) error {
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt != "application/json" {
		return &Error{Status: http.StatusUnsupportedMediaType, Code: "unsupported_media_type", Message: "Content-Type must be application/json"}
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxJSONBody))
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return err
		}
		return BadRequest("bad_json", "Malformed JSON body")
	}
	if _, err := dec.Token(); err != io.EOF {
		return BadRequest("bad_json", "Unexpected data after JSON body")
	}
	return nil
}

// PathInt64 parses a numeric path parameter; a malformed value is a 404.
func PathInt64(r *http.Request, name string) (int64, error) {
	n, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || n <= 0 {
		return 0, ErrNotFound
	}
	return n, nil
}

// Page is the envelope of every paginated list: pass NextCursor back as
// ?cursor= to get the following page; null means there are no more items.
// Cursors are opaque strings chosen by the endpoint (store.Cursor for
// message lists, usually the last id elsewhere).
type Page[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"nextCursor"`
}

// PageParams reads the standard ?limit= and ?cursor= query parameters.
// cursor is "" for the first page.
func PageParams(r *http.Request, defaultLimit, maxLimit int) (limit int, cursor string, err error) {
	q := r.URL.Query()
	limit = defaultLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxLimit {
			return 0, "", BadRequest("invalid_limit", fmt.Sprintf("limit must be between 1 and %d", maxLimit))
		}
		limit = n
	}
	return limit, q.Get("cursor"), nil
}

// ErrInvalidCursor is what endpoints return for a cursor they cannot parse.
var ErrInvalidCursor = BadRequest("invalid_cursor", "Malformed cursor")

// NewPage builds a Page from rows fetched with LIMIT limit+1: the extra row
// only signals that another page exists. conv maps a row to its JSON shape,
// cursorOf yields the cursor that continues after a row.
func NewPage[R, T any](rows []R, limit int, conv func(R) T, cursorOf func(R) string) Page[T] {
	p := Page[T]{Items: make([]T, 0, min(len(rows), limit))}
	if len(rows) > limit {
		rows = rows[:limit]
		next := cursorOf(rows[limit-1])
		p.NextCursor = &next
	}
	for _, r := range rows {
		p.Items = append(p.Items, conv(r))
	}
	return p
}

// ---------------------------------------------------------------- client address

// ClientIP returns the address of the real client: the TCP peer, or the
// right-most untrusted entry of X-Forwarded-For when the peer is a trusted
// proxy (config.TrustedProxies).
//
// Privacy: use it for in-memory rate limits only. It must never be stored
// (database, files), published on the bus, put into a message or written to
// the log (see internal/logip).
func (s *Server) ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	if !s.trusted(peer) {
		return peer.String()
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		addr = addr.Unmap()
		if !s.trusted(addr) {
			return addr.String()
		}
	}
	return peer.String()
}

func (s *Server) trusted(a netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- top-level handler

// Handler returns the complete HTTP handler: panic recovery, access log,
// security headers, cross-origin protection, the API mux and the SPA.
// Routes must be registered before the first call.
func (s *Server) Handler() http.Handler {
	s.once.Do(s.build)
	return s.handler
}

func (s *Server) build() {
	s.mux.Handle("/api/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.WriteError(w, r, ErrNotFound)
	}))
	s.mux.Handle("GET /robots.txt", http.HandlerFunc(s.handleRobots))
	s.mux.Handle("GET /sitemap.xml", http.HandlerFunc(s.handleSitemap))
	s.mux.Handle("/", s.spaHandler())

	// Rejects state-changing requests that a browser marks as cross-site
	// (Sec-Fetch-Site / Origin). Non-browser clients are unaffected.
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.WriteError(w, r, &Error{Status: http.StatusForbidden, Code: "cross_origin", Message: "Cross-origin request refused"})
	}))
	s.routesMu.Lock()
	for _, p := range s.crossOrigin {
		cop.AddInsecureBypassPattern(p)
	}
	s.routesMu.Unlock()
	var h http.Handler = cop.Handler(s.mux)
	if s.cfg != nil && len(s.cfg.WebRedirectHosts()) > 0 && s.cfg.PublicURL != "" {
		// Inside the security headers: the 308 carries HSTS like every
		// other answer of the old host.
		h = s.webRedirect(h, s.cfg.WebRedirectHosts(), s.cfg.PublicURL)
	}
	h = s.securityHeaders(h)
	if hosts := s.hosts; len(hosts) > 0 {
		app := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			other, ok := hosts[hostOf(r)]
			if !ok {
				app.ServeHTTP(w, r)
				return
			}
			// Only a well-formed challenge, and only to the ACME route: never
			// the rest of the app (an escaped path must not reach the SPA).
			if acmeChallengeRe.MatchString(r.URL.Path) && r.URL.RawPath == "" {
				// Through the mux, not the handler Handler returns: only
				// ServeHTTP fills in r.PathValue("token"), and without it the
				// ACME route answers 404 (the CA refused pay.* that way).
				if _, pattern := s.mux.Handler(r); pattern == acmeChallengeRoute {
					s.mux.ServeHTTP(w, r)
					return
				}
			}
			other.ServeHTTP(w, r)
		})
	}
	h = s.accessLog(h)
	s.handler = s.recoverer(h)
}

// apiCSP makes everything served under /api/ inert when a browser navigates
// to it directly: an HTML or SVG attachment opened in a tab cannot run
// script or read our origin's cookies/storage. Handlers that need something
// else (e.g. an inline PDF) may replace the header on their response.
const apiCSP = "default-src 'none'; sandbox; frame-ancestors 'none'"

// EnvHSTSIncludeSubdomains ("1") adds includeSubDomains to HSTS on the
// public web host (the host of UPLANCEMAIL_PUBLIC_URL) only. Off by
// default: it binds every subdomain of that host's domain to HTTPS, which is
// only right when that domain is the web app's own and all its subdomains
// serve HTTPS. Never on a host whose domain other services share.
const EnvHSTSIncludeSubdomains = "UPLANCEMAIL_HSTS_INCLUDE_SUBDOMAINS"

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	appCSP := s.appCSP()
	subHost := ""
	if s.cfg != nil && strings.TrimSpace(s.cfg.Getenv(EnvHSTSIncludeSubdomains)) == "1" {
		subHost = config.PublicHost(s.cfg.PublicURL)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if s.cfg.CookieSecure {
			// Secure cookies mean the site is only served over HTTPS (TLS ends
			// at the reverse proxy); never let a browser fall back to HTTP.
			hsts := "max-age=31536000"
			if subHost != "" && hostOf(r) == subHost {
				hsts += "; includeSubDomains"
			}
			h.Set("Strict-Transport-Security", hsts)
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Content-Security-Policy", apiCSP)
		} else {
			h.Set("Content-Security-Policy", appCSP)
		}
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach Flush etc. (needed for SSE).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			return // static assets are not interesting
		}
		lvl := slog.LevelDebug
		if sw.status >= 500 {
			lvl = slog.LevelWarn
		}
		s.log.Log(r.Context(), lvl, "http", "method", r.Method, "path", LogPath(r.URL.Path), "status", sw.status,
			"ms", time.Since(start).Milliseconds(), logip.Attr("ip", s.ClientIP(r))) // no client address unless the dev switch is on
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.log.Error("handler panicked", "path", LogPath(r.URL.Path), "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
				JSON(w, http.StatusInternalServerError, map[string]any{
					"error": &Error{Code: "internal", Message: "Internal server error"}})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// The ACME HTTP-01 route (internal/acme registers it) and the only paths a
// HandleHost host passes on to it.
const acmeChallengeRoute = "GET /.well-known/acme-challenge/{token}"

var acmeChallengeRe = regexp.MustCompile(`^/\.well-known/acme-challenge/[A-Za-z0-9_-]+$`)
