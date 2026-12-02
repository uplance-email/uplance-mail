package discord

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

var errNoRows = sql.ErrNoRows

// Rate limits (memory only).
var (
	startLimit    = auth.Limit{Max: 10, Window: time.Hour}
	callbackLimit = auth.Limit{Max: 20, Window: time.Hour}
	unlinkLimit   = auth.Limit{Max: 10, Window: time.Hour}
	statusLimit   = auth.Limit{Max: 30, Window: time.Minute}
)

// settingsPath is where the browser lands after the callback.
const settingsPath = "/settings/account"

func (s *service) routes() {
	api := s.a.API
	api.User("GET /api/account/discord", s.status)
	api.User("POST /api/account/discord/start", s.startLink)
	api.User("DELETE /api/account/discord", s.unlink)
	// Public so the browser lands on the settings page with a reason instead
	// of a JSON error; the session middleware still runs (a restricted
	// session, password change required, is seen as signed out) and the
	// handler requires the session the state was made for.
	api.Public("GET "+CallbackPath, s.callback)
	s.adminRoutes()
}

// StatusDTO is the settings page's view of the link.
type StatusDTO struct {
	Available bool     `json:"available"` // linking is possible (configured and switched on)
	Linked    bool     `json:"linked"`
	Username  string   `json:"username"`           // "" when Discord could not be asked
	LinkedAt  *string  `json:"linkedAt,omitempty"` // RFC 3339
	Roles     []string `json:"roles"`              // "verified", "early_adopter"
}

func (s *service) status(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	if _, ok := s.a.Auth.Take("discord:status:"+strconv.FormatInt(u.ID, 10), statusLimit); !ok {
		return &auth.RateLimitedError{RetryAfter: statusLimit.Window}
	}
	dto := StatusDTO{Available: s.available(ctx), Roles: []string{}}
	m, err := s.memberOf(ctx, u.ID)
	if err != nil {
		return err
	}
	if m != nil {
		dto.Linked = true
		var at int64
		_ = s.st.Reader().QueryRowContext(ctx, `SELECT linked_at FROM discord_links WHERE user_id = ?`, u.ID).Scan(&at)
		ts := time.UnixMilli(at).UTC().Format(time.RFC3339)
		dto.LinkedAt = &ts
		dto.Username = s.username(ctx, m.discordID)
		if s.cfg.ok() && s.enabled(ctx) {
			dto.Roles = s.roles(ctx).grantedKinds(m)
		}
	}
	httpapi.JSON(w, http.StatusOK, dto)
	return nil
}

// username asks the bot for the user's name, cached in memory (a failure
// too, for nameFailTTL). Concurrent askers for the same id share one call.
func (s *service) username(ctx context.Context, discordID string) string {
	s.mu.Lock()
	if c, ok := s.names[discordID]; ok && s.now().Before(c.until) {
		s.mu.Unlock()
		return c.name
	}
	if !s.cfg.ok() {
		s.mu.Unlock()
		return ""
	}
	if l, ok := s.lookups[discordID]; ok {
		s.mu.Unlock()
		select {
		case <-l.done:
			return l.name
		case <-ctx.Done():
			return ""
		}
	}
	l := &lookup{done: make(chan struct{})}
	s.lookups[discordID] = l
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.lookups, discordID)
		s.mu.Unlock()
		close(l.done)
	}()
	// Not tied to this request: the others waiting for it should not fail
	// because the first asker went away.
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	du, err := s.cl.user(cctx, discordID)
	if err != nil {
		s.log.Info("discord: username not available", "reason", s.cl.redact(err.Error()))
		s.cacheNameFor(discordID, "", nameFailTTL)
		return ""
	}
	l.name = du.name()
	s.cacheNameFor(discordID, l.name, nameTTL)
	return l.name
}

func (s *service) cacheName(discordID, name string) { s.cacheNameFor(discordID, name, nameTTL) }

func (s *service) cacheNameFor(discordID, name string, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.names) >= maxNames {
		s.names = map[string]cachedName{}
	}
	s.names[discordID] = cachedName{name: name, until: s.now().Add(ttl)}
}

// ---------------------------------------------------------------- start

func (s *service) startLink(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u, sess := httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx)
	if sess == nil {
		return httpapi.ErrUnauthorized
	}
	if !s.available(ctx) {
		return httpapi.Conflict("discord_unavailable", "Linking a Discord account is not available on this server.")
	}
	if _, ok := s.a.Auth.Take("discord:start:"+strconv.FormatInt(u.ID, 10), startLimit); !ok {
		return &auth.RateLimitedError{RetryAfter: startLimit.Window}
	}
	b := make([]byte, 32) // 256 bits
	if _, err := rand.Read(b); err != nil {
		return err
	}
	state := base64.RawURLEncoding.EncodeToString(b)
	now := s.now()
	s.mu.Lock()
	for k, v := range s.states {
		if now.After(v.expires) {
			delete(s.states, k)
		}
	}
	// At most statesPerUser live states per user: a new start drops the
	// oldest, so nobody holds many slots of the map.
	var mine []string
	for k, v := range s.states {
		if v.userID == u.ID {
			mine = append(mine, k)
		}
	}
	for len(mine) >= statesPerUser {
		oldest := 0
		for i, k := range mine {
			if s.states[k].seq < s.states[mine[oldest]].seq {
				oldest = i
			}
		}
		delete(s.states, mine[oldest])
		mine = append(mine[:oldest], mine[oldest+1:]...)
	}
	if len(s.states) >= maxStates {
		s.mu.Unlock()
		return &auth.RateLimitedError{RetryAfter: time.Minute}
	}
	s.seq++
	s.states[state] = pendingState{userID: u.ID, sessionID: sess.ID, slot: httpapi.AccountSlot(ctx), expires: now.Add(stateTTL), seq: s.seq}
	s.mu.Unlock()
	httpapi.JSON(w, http.StatusOK, map[string]string{"url": s.cl.authorizeLink(state)})
	return nil
}

// takeState removes and returns a state (single use).
func (s *service) takeState(state string) (pendingState, bool) {
	if state == "" || len(state) > 100 {
		return pendingState{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.states[state]
	if ok {
		delete(s.states, state)
	}
	if !ok || s.now().After(st.expires) {
		return pendingState{}, false
	}
	return st, true
}

// ---------------------------------------------------------------- callback

func (s *service) callback(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	done := func(reason string) error {
		target := settingsPath + "?discord=linked"
		if reason != "" {
			target = settingsPath + "?discord=error&reason=" + reason
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		http.Redirect(w, r, target, http.StatusSeeOther)
		return nil
	}
	u, sess := httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx)
	bucket := "discord:callback:"
	if u != nil {
		bucket += "user:" + strconv.FormatInt(u.ID, 10)
	} else {
		bucket += "client:" + auth.ClientKey(s.a.API.ClientIP(r)) // memory only
	}
	if _, ok := s.a.Auth.Take(bucket, callbackLimit); !ok {
		return done("rate")
	}
	q := r.URL.Query()
	st, ok := s.takeState(q.Get("state"))
	if !ok {
		return done("state")
	}
	// The session of the account slot that started the link (Discord's
	// redirect names none, so the router gave slot 0's).
	u, sess = s.a.API.SlotSession(r, st.slot)
	if u == nil || sess == nil || st.userID != u.ID || st.sessionID != sess.ID {
		return done("session")
	}
	if q.Get("error") != "" {
		return done("denied")
	}
	code := q.Get("code")
	if code == "" || len(code) > 512 {
		return done("denied")
	}
	if !s.available(ctx) {
		return done("unavailable")
	}
	// A call refused for a 429 (or while backing off from one) is "rate":
	// trying again later helps, unlike a Discord error.
	failed := func(err error) error {
		if backingOff(err) {
			return done("rate")
		}
		return done("discord")
	}
	// A database error ends on the settings page too, not on a JSON error
	// in the browser's address bar.
	broken := func(err error) error {
		s.log.Error("discord: callback failed", "err", err)
		return done("server")
	}
	token, err := s.cl.exchange(ctx, code)
	if err != nil {
		s.log.Warn("discord: code exchange failed", "reason", s.cl.redact(err.Error()))
		return failed(err)
	}
	defer func() {
		// The token was needed for this request only: end it at Discord.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := s.cl.revoke(rctx, token); err != nil {
			s.log.Info("discord: token revocation failed", "reason", s.cl.redact(err.Error()))
		}
	}()
	du, err := s.cl.me(ctx, token)
	if err != nil {
		s.log.Warn("discord: user lookup failed", "reason", s.cl.redact(err.Error()))
		return failed(err)
	}
	var owner int64
	switch err := s.st.Reader().QueryRowContext(ctx, `SELECT user_id FROM discord_links WHERE discord_user_id = ?`, du.ID).Scan(&owner); {
	case err == nil && owner != u.ID:
		return done("taken")
	case err != nil && !errors.Is(err, errNoRows):
		return broken(err)
	}
	if err := s.cl.join(ctx, du.ID, token); err != nil {
		s.log.Warn("discord: guild join failed", "reason", s.cl.redact(err.Error()))
		if backingOff(err) {
			return done("rate")
		}
		return done("join")
	}
	if err := s.store(ctx, u.ID, du.ID); err != nil {
		if errors.Is(err, store.ErrExists) {
			return done("taken")
		}
		return broken(err)
	}
	s.cacheName(du.ID, du.name())
	if m, err := s.memberOf(ctx, u.ID); err == nil && m != nil {
		if err := s.refreshExcluded(ctx); err != nil {
			s.log.Warn("discord: ranking not refreshed", "err", err)
		}
		if m2, err := s.memberOf(ctx, u.ID); err == nil && m2 != nil {
			m = m2
		}
		retired, _ := s.retiredRoles(ctx)
		if _, err := s.syncMember(ctx, s.roles(ctx), retired, m); err != nil && !gone(err) {
			// The link stands; the next resync tries again (a staff
			// member's team role the next staff sync, within a minute).
			s.log.Warn("discord: roles not given", "reason", s.cl.redact(err.Error()))
			if forbidden(err) {
				s.noteRoleError(ctx, sourceLink, err)
			}
		}
	}
	s.audit(ctx, u.ID, "discord.link")
	return done("")
}

// store saves the link. A previous link of the user to another Discord
// account ends (the trigger queues its role removal); a queued removal for
// this Discord account is dropped. The worker may be taking that account's
// roles back right now: a resync then puts them back.
func (s *service) store(ctx context.Context, userID int64, discordID string) error {
	dropped := false
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		dropped = false
		var owner int64
		err := tx.QueryRowContext(ctx, `SELECT user_id FROM discord_links WHERE discord_user_id = ?`, discordID).Scan(&owner)
		switch {
		case err == nil && owner != userID:
			return store.ErrExists
		case err == nil:
			return nil // linked already
		case !errors.Is(err, errNoRows):
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM discord_links WHERE user_id = ?`, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO discord_links (user_id, discord_user_id, linked_at) VALUES (?, ?, ?)`,
			userID, discordID, s.now().UnixMilli()); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return store.ErrExists
			}
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM discord_unlinks WHERE discord_user_id = ?`, discordID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err == nil && n > 0 {
			dropped = true
		}
		return nil
	})
	if err == nil && dropped {
		s.requestSync()
	}
	return err
}

// ---------------------------------------------------------------- unlink

func (s *service) unlink(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	if _, ok := s.a.Auth.Take("discord:unlink:"+strconv.FormatInt(u.ID, 10), unlinkLimit); !ok {
		return &auth.RateLimitedError{RetryAfter: unlinkLimit.Window}
	}
	var discordID string
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT discord_user_id FROM discord_links WHERE user_id = ?`, u.ID).Scan(&discordID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM discord_links WHERE user_id = ?`, u.ID) // the trigger queues the removal
		return err
	})
	if errors.Is(err, errNoRows) {
		httpapi.NoContent(w)
		return nil
	}
	if err != nil {
		return err
	}
	// Take the roles back now; what fails stays queued for the worker.
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	s.processUnlinks(pctx, discordID)
	s.mu.Lock()
	delete(s.names, discordID)
	s.mu.Unlock()
	s.audit(ctx, u.ID, "discord.unlink")
	httpapi.NoContent(w)
	return nil
}

// audit records an action of the user. No Discord id: the admin's audit
// view shows that the account is linked, not to whom.
func (s *service) audit(ctx context.Context, userID int64, action string) {
	if err := s.st.Audit(ctx, store.AuditEntry{UserID: userID, Actor: "web", Action: action}); err != nil {
		s.log.Warn("audit write failed", "action", action, "err", err)
	}
}
