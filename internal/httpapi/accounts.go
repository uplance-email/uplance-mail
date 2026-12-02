package httpapi

// Several accounts in one browser (docs/ARCHITECTURE.md, "Several accounts
// in one browser"). Each account signed in in a browser has its own slot:
// its own session cookie (HttpOnly, SameSite=Lax, __Host- with Secure
// cookies), its own session row, its own CSRF token. Slot 0 is the cookie
// every browser had before (SessionCookie / SessionCookieSecure), slots 1 to
// 4 add "_<n>" to that name.
//
// Every request names the slot it acts as: the X-Uplance-Account header
// (the web app sends it on every call), or the _acct query parameter where
// no header can be set (EventSource, download links, image src). Without
// either it is slot 0, which is what clients that know nothing of slots
// (an older desktop app, scripts) get. A request only ever sees the
// session of its slot: the user, the session, the CSRF token compared on
// unsafe methods, the keyring. Naming another slot never adds rights: it
// picks among the cookies this browser holds, and a cross-site page can
// neither set the header nor read an answer, and its unsafe requests are
// refused before (CrossOriginProtection) and fail the CSRF check of the
// slot they name.
//
// The selected slot is echoed in the response header X-Uplance-Account, so
// the web app notices when something in between (a proxy, an older desktop
// app) dropped its header and the answer came from another account.

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"uplancemail/internal/auth"
	"uplancemail/internal/store"
)

const (
	// MaxAccountSlots is how many accounts one browser can be signed in to
	// at once.
	MaxAccountSlots = 5
	// AccountHeader names the slot a request acts as ("0" to "4"); the
	// response carries the slot that was used.
	AccountHeader = "X-Uplance-Account"
	// AccountQuery is the same as a query parameter, for requests that cannot
	// carry a header.
	AccountQuery = "_acct"
	// AccountSignedInHeader names, on a 409 "account_signed_in", the slot
	// that already holds the account (the error body keeps its usual shape).
	AccountSignedInHeader = "X-Uplance-Account-Signed-In"
)

var (
	errBadAccount = &Error{Status: http.StatusBadRequest, Code: "invalid_account",
		Message: "Invalid account selection (" + AccountHeader + " must be 0 to 4)"}
	errAccountNotSelected = &Error{Status: http.StatusBadRequest, Code: "account_not_selected",
		Message: "Several accounts are signed in in this browser: name the account (" + AccountHeader + ") for team pages"}
)

func parseSlot(v string) (int, bool) {
	if len(v) != 1 || v[0] < '0' || v[0] >= '0'+MaxAccountSlots {
		return 0, false
	}
	return int(v[0] - '0'), true
}

// requestSlot is the slot the request selects and whether it named one.
// Several values, a value out of range, or a header and a query parameter
// that disagree are an error.
func requestSlot(r *http.Request) (slot int, explicit bool, err error) {
	hv := r.Header.Values(AccountHeader)
	var qv []string
	if r.URL != nil && r.URL.RawQuery != "" {
		qv = r.URL.Query()[AccountQuery]
	}
	if len(hv) > 1 || len(qv) > 1 {
		return 0, false, errBadAccount
	}
	slot = -1
	for _, v := range append(hv, qv...) {
		n, ok := parseSlot(v)
		if !ok || (slot >= 0 && n != slot) {
			return 0, false, errBadAccount
		}
		slot = n
	}
	if slot < 0 {
		return 0, false, nil
	}
	return slot, true, nil
}

// slotOf is the request's slot (0 when it named none or an invalid one: the
// router refused those before any handler ran).
func slotOf(r *http.Request) int {
	n, _, err := requestSlot(r)
	if err != nil {
		return 0
	}
	return n
}

// AccountSlot is the slot the request acts as (0 to MaxAccountSlots-1).
func AccountSlot(ctx context.Context) int {
	n, _ := ctx.Value(slotKey).(int)
	return n
}

// slotCookieName is the session cookie of a slot.
func (s *Server) slotCookieName(slot int) string {
	if slot == 0 {
		return s.SessionCookieName()
	}
	return s.SessionCookieName() + "_" + strconv.Itoa(slot)
}

// slotToken is the session token of a slot, or "". With Secure cookies only
// the __Host- name counts (SessionToken).
func (s *Server) slotToken(r *http.Request, slot int) string {
	name := s.slotCookieName(slot)
	for _, c := range r.Cookies() {
		if c.Name == name && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

// signedInSlots counts the slots that carry a session cookie (not checked).
func (s *Server) signedInSlots(r *http.Request) int {
	n := 0
	for i := range MaxAccountSlots {
		if s.slotToken(r, i) != "" {
			n++
		}
	}
	return n
}

func (s *Server) setSlotCookie(w http.ResponseWriter, slot int, token string) {
	c := &http.Cookie{
		Name:     s.slotCookieName(slot),
		Value:    token,
		Path:     "/", // required by the __Host- prefix, and no Domain
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(s.cfg.SessionTTL.Seconds()),
	}
	if token == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

// endSession ends a session by its token: the keyring the server holds for
// it and the row.
func (s *Server) endSession(ctx context.Context, token string) error {
	if s.keys != nil {
		s.keys.Forget(auth.SessionID(token))
	}
	return s.auth.Logout(ctx, token)
}

// otherSlotOf finds the slot (other than skip) in which this browser is
// already signed in to userID, or -1.
func (s *Server) otherSlotOf(r *http.Request, skip int, userID int64) int {
	for i := range MaxAccountSlots {
		if i == skip {
			continue
		}
		tok := s.slotToken(r, i)
		if tok == "" {
			continue
		}
		if u, _, err := s.auth.Peek(r.Context(), tok); err == nil && u.ID == userID {
			return i
		}
	}
	return -1
}

// SlotSession is the user and session of one account slot of the request's
// browser, or nils: for a callback that a third party redirects to (it
// cannot name a slot) and that remembered the slot itself, e.g. the Discord
// link. The router's rules hold: nothing while the password must be
// changed, nothing for a suspended account or an ended session.
func (s *Server) SlotSession(r *http.Request, slot int) (*store.User, *store.Session) {
	if slot < 0 || slot >= MaxAccountSlots {
		return nil, nil
	}
	tok := s.slotToken(r, slot)
	if tok == "" {
		return nil, nil
	}
	u, sess, err := s.auth.Session(r.Context(), tok)
	if err != nil || u.PasswordChangeRequired() {
		return nil, nil
	}
	return u, sess
}

// refuseDuplicate answers a sign-in of an account that another slot of this
// browser already holds: the new session ends and the answer is 409
// "account_signed_in" naming that slot (AccountSignedInHeader), so the app
// switches there. An account is signed in in one slot of a browser at most.
// Callers run it before anything of the sign-in is unlocked, switched or
// made (a key generation and its recovery key would be lost with the 409).
// True when it answered.
func (s *Server) refuseDuplicate(w http.ResponseWriter, r *http.Request, token string, u *store.User) bool {
	other := s.otherSlotOf(r, slotOf(r), u.ID)
	if other < 0 {
		return false
	}
	if err := s.endSession(r.Context(), token); err != nil {
		s.log.Warn("ending a duplicate session failed", "user", u.ID, "err", err)
	}
	w.Header().Set(AccountSignedInHeader, strconv.Itoa(other))
	s.WriteError(w, r, &Error{Status: http.StatusConflict, Code: "account_signed_in",
		Message: "This account is already signed in in this browser."})
	return true
}

// AccountSlotDTO is one account signed in in this browser
// (GET /api/auth/accounts).
type AccountSlotDTO struct {
	Slot        int    `json:"slot"`
	ID          int64  `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"displayName"`
	// Unread is the number of unread messages in the inbox (a counter the
	// server keeps anyway; nothing of the messages themselves).
	Unread int `json:"unread"`
	// Staff: the account has a team role (the app shows which account acts
	// on team pages).
	Staff bool `json:"staff"`
	// PasswordChangeRequired: the account opens nothing but the password
	// change (docs/E2EE.md); no unread count then.
	PasswordChangeRequired bool `json:"passwordChangeRequired,omitempty"`
	// PushTag is the account's tag in Web Push payloads (internal/notify
	// accountTag; "" without push): the service worker opens a notification
	// in the slot whose tag it carries.
	PushTag string `json:"pushTag,omitempty"`
}

// SetAccountTag installs the function that gives an account its push tag
// (AccountSlotDTO.PushTag). Call it in Init.
func (s *Server) SetAccountTag(f func(ctx context.Context, userID int64) string) {
	s.routesMu.Lock()
	s.accountTag = f
	s.routesMu.Unlock()
}

// handleAccounts lists the accounts signed in in this browser, one per
// slot cookie, for the account menu and the unread badges of the accounts
// the tab does not show. It reads, never acts: the sessions are looked at
// without sliding their expiry (auth.Service.Peek), so polling the badges
// keeps no idle session alive. A slot whose session is gone (expired,
// signed out elsewhere, revoked) is left out and its cookie deleted.
func (s *Server) handleAccounts(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	out := []AccountSlotDTO{}
	for i := range MaxAccountSlots {
		tok := s.slotToken(r, i)
		if tok == "" {
			continue
		}
		u, _, err := s.auth.Peek(ctx, tok)
		if err != nil {
			if errors.Is(err, auth.ErrNoSession) {
				s.setSlotCookie(w, i, "")
				continue
			}
			return err
		}
		a := AccountSlotDTO{Slot: i, ID: u.ID, Email: u.Email, DisplayName: u.DisplayName, Staff: u.IsStaff(),
			PasswordChangeRequired: u.PasswordChangeRequired()}
		if s.accountTag != nil {
			a.PushTag = s.accountTag(ctx, u.ID)
		}
		if !a.PasswordChangeRequired {
			if mb, err := s.st.MailboxBySpecialUse(ctx, u.ID, store.SpecialInbox); err == nil {
				a.Unread = mb.Unseen
			}
		}
		out = append(out, a)
	}
	w.Header().Set("Cache-Control", "no-store")
	JSON(w, http.StatusOK, map[string]any{"accounts": out, "max": MaxAccountSlots})
	return nil
}

// handleLogoutAll signs this browser out of every account: each slot's
// session ends and its cookie goes. Like POST /api/auth/logout it needs no
// CSRF token (cross-site posts are refused anyway, and the worst a forged
// one could do is sign out).
//
// A failure to end one session does not stop the others: every slot is
// tried, every slot cookie is deleted, and the failures are reported
// together (the browser is signed out either way; a session left on the
// server expires, or ends at "sign out other sessions").
func (s *Server) handleLogoutAll(w http.ResponseWriter, r *http.Request) error {
	var errs []error
	for i := range MaxAccountSlots {
		if tok := s.slotToken(r, i); tok != "" {
			if err := s.endSession(r.Context(), tok); err != nil {
				errs = append(errs, err)
			}
		}
		s.setSlotCookie(w, i, "")
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	NoContent(w)
	return nil
}
