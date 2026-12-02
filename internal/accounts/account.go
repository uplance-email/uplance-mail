package accounts

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// ---------------------------------------------------------------- profile

type tierDTO struct {
	Name        string `json:"name"`
	SendPerHour int64  `json:"sendPerHour"` // -1 = unlimited
	SendPerDay  int64  `json:"sendPerDay"`
	MaxRcpts    int64  `json:"maxRcpts"`
}

type accountDTO struct {
	ID          int64  `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"displayName"` // optional, "" = none
	// AccountNumber signs the user in to the web app (canonical form);
	// AccountNumberConfirmed: they said they saved it.
	AccountNumber          string    `json:"accountNumber"`
	AccountNumberConfirmed bool      `json:"accountNumberConfirmed"`
	IsAdmin                bool      `json:"isAdmin"`
	CreatedAt              time.Time `json:"createdAt"`
	RecoveryEmail          string    `json:"recoveryEmail"`        // confirmed
	RecoveryEmailPending   string    `json:"recoveryEmailPending"` // awaiting confirmation, "" = none
	QuotaBytes             int64     `json:"quotaBytes"`
	UsedBytes              int64     `json:"usedBytes"`
	Tier                   tierDTO   `json:"tier"`
}

func (h *handler) account(ctx context.Context, userID int64) (accountDTO, error) {
	u, err := h.st.UserByID(ctx, userID)
	if err != nil {
		return accountDTO{}, err
	}
	dto := accountDTO{ID: u.ID, Email: u.Email, DisplayName: u.DisplayName, AccountNumber: u.AccountNumber,
		AccountNumberConfirmed: !u.AccountNumberConfirmedAt.IsZero(), IsAdmin: u.IsAdmin, CreatedAt: u.CreatedAt.UTC(),
		RecoveryEmail: u.RecoveryEmail, RecoveryEmailPending: h.pendingRecovery(ctx, u.ID), QuotaBytes: u.QuotaBytes, UsedBytes: u.UsedBytes}
	if t, err := h.st.TierByID(ctx, u.TierID); err == nil {
		dto.Tier.Name = t.Name
	}
	if l, err := h.st.UserLimits(ctx, u.ID); err == nil {
		dto.Tier.SendPerHour, dto.Tier.SendPerDay, dto.Tier.MaxRcpts = l.SendPerHour, l.SendPerDay, l.MaxRcpts
	}
	return dto, nil
}

func (h *handler) getAccount(w http.ResponseWriter, r *http.Request) error {
	dto, err := h.account(r.Context(), httpapi.UserFrom(r.Context()).ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, dto)
	return nil
}

// POST /api/account/account-number/confirm: the user saved their account
// number; the reminder in the web app goes away. Idempotent.
func (h *handler) confirmAccountNumber(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	if u.AccountNumberConfirmedAt.IsZero() {
		if err := h.st.ConfirmAccountNumber(ctx, u.ID); err != nil {
			return err
		}
		h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "account.number.confirm"})
	}
	httpapi.NoContent(w)
	return nil
}

func (h *handler) patchAccount(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var in struct {
		DisplayName *string `json:"displayName"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if in.DisplayName != nil {
		name := strings.TrimSpace(*in.DisplayName)
		if !singleLine(name, 100) {
			return httpapi.Invalid(map[string]string{"displayName": "Use at most 100 characters on one line."})
		}
		if err := h.st.UpdateUser(ctx, u.ID, store.UserUpdate{DisplayName: &name}); err != nil {
			return err
		}
		// The default identity follows the profile name unless it was changed on its own.
		if ids, err := h.st.ListIdentities(ctx, u.ID); err == nil {
			for _, id := range ids {
				if id.IsDefault && id.DisplayName == u.DisplayName {
					id.DisplayName = name
					if err := h.st.SaveIdentity(ctx, id); err != nil {
						h.log.Warn("identity name update failed", "err", err)
					}
				}
			}
		}
	}
	return h.getAccount(w, r)
}

func (h *handler) setRecoveryEmail(w http.ResponseWriter, r *http.Request) error {
	ctx := withBrowserLang(r)
	u := httpapi.UserFrom(ctx)
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		AuthKey  []byte `json:"authKey"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := h.checkPassword(ctx, u, in.Password, in.AuthKey, "password"); err != nil {
		return err
	}
	if strings.TrimSpace(in.Email) == "" {
		empty := ""
		if err := h.st.UpdateUser(ctx, u.ID, store.UserUpdate{RecoveryEmail: &empty}); err != nil {
			return err
		}
		h.dropTokens(ctx, u.ID, "recovery")
		h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "account.recovery_email.remove"})
		return h.getAccount(w, r)
	}
	addr, ok := normEmail(in.Email)
	if !ok {
		return httpapi.Invalid(map[string]string{"email": "This is not a valid email address."})
	}
	if own, _ := h.st.UserByEmail(ctx, addr); own != nil && own.ID == u.ID {
		return httpapi.Invalid(map[string]string{"email": "Use an address outside this account."})
	}
	if err := h.limit(ctx, "accounts:mail:"+itoa(u.ID), limitMail, true); err != nil {
		return err
	}
	if err := h.sendRecoveryConfirm(ctx, u, addr); err != nil {
		return err
	}
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "account.recovery_email.set", Target: addr})
	return h.getAccount(w, r)
}

func (h *handler) deleteAccount(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var in struct {
		Password string `json:"password"`
		AuthKey  []byte `json:"authKey"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := h.checkPassword(ctx, u, in.Password, in.AuthKey, "password"); err != nil {
		return err
	}
	if httpapi.IsAdministrator(ctx) {
		return httpapi.BadRequest("admin_account", "Administrator accounts cannot delete themselves. Ask another administrator.")
	}
	if err := h.st.DeleteUser(ctx, u.ID); err != nil {
		return err
	}
	h.audit(ctx, store.AuditEntry{Action: "account.delete", Target: u.Email, Detail: map[string]any{"userId": u.ID}})
	h.a.API.ClearSessionCookie(w, r)
	httpapi.NoContent(w)
	return nil
}

// ---------------------------------------------------------------- sessions

// sessionDTO is one web session: when, and the browser it was opened with.
// Where from is not known: no IP address is stored.
type sessionDTO struct {
	ID         string    `json:"id"`
	Current    bool      `json:"current"`
	CreatedAt  time.Time `json:"createdAt"`
	LastSeenAt time.Time `json:"lastSeenAt"`
	UserAgent  string    `json:"userAgent"`
}

func (h *handler) listSessions(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u, cur := httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx)
	rows, err := h.st.Reader().QueryContext(ctx, `SELECT id, created_at, last_seen_at, user_agent FROM sessions
		WHERE user_id = ? AND expires_at > ? ORDER BY last_seen_at DESC LIMIT 200`, u.ID, h.now().UnixMilli())
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []sessionDTO{}
	for rows.Next() {
		var s sessionDTO
		var created, seen int64
		if err := rows.Scan(&s.ID, &created, &seen, &s.UserAgent); err != nil {
			return err
		}
		s.CreatedAt, s.LastSeenAt = time.UnixMilli(created).UTC(), time.UnixMilli(seen).UTC()
		s.Current = s.ID == cur.ID
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

func (h *handler) revokeSession(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u, cur := httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx)
	id := r.PathValue("id")
	if id == cur.ID {
		return httpapi.BadRequest("current_session", "Sign out to end this session.")
	}
	var one int
	err := h.st.Reader().QueryRowContext(ctx, `SELECT 1 FROM sessions WHERE id = ? AND user_id = ?`, id, u.ID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	if err := h.st.DeleteSession(ctx, id); err != nil {
		return err
	}
	h.a.Keys.Forget(id) // its unlocked keys leave memory now, not when the cache entry ages out
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "account.session.revoke"})
	httpapi.NoContent(w)
	return nil
}

func (h *handler) revokeOtherSessions(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u, cur := httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx)
	if err := h.st.DeleteUserSessions(ctx, u.ID, cur.ID); err != nil {
		return err
	}
	h.a.Keys.ForgetUserExcept(u.ID, cur.ID)
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "account.session.revoke_others"})
	httpapi.NoContent(w)
	return nil
}

// ---------------------------------------------------------------- app passwords

type appPasswordDTO struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Scopes     []string   `json:"scopes"` // "imap", "smtp", "dav"
	CreatedAt  time.Time  `json:"createdAt"`
	LastUsedAt *time.Time `json:"lastUsedAt"` // when, never where from
}

func toAppPasswordDTO(ap *store.AppPassword) appPasswordDTO {
	scopes := ap.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	return appPasswordDTO{ID: ap.ID, Name: ap.Name, Scopes: scopes, CreatedAt: ap.CreatedAt.UTC(), LastUsedAt: timePtr(ap.LastUsedAt)}
}

func (h *handler) listAppPasswords(w http.ResponseWriter, r *http.Request) error {
	list, err := h.st.ListAppPasswords(r.Context(), httpapi.UserFrom(r.Context()).ID)
	if err != nil {
		return err
	}
	out := make([]appPasswordDTO, 0, len(list))
	for _, ap := range list {
		out = append(out, toAppPasswordDTO(ap))
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

func (h *handler) createAppPassword(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var in struct {
		Name     string `json:"name"`
		Password string `json:"password"`
		AuthKey  []byte `json:"authKey"` // sign-in v2: the browser wraps the slot (PUT /api/keys/app-slots/{id})
		// What it signs in to (store.AppScopes). Left out (older web
		// apps, like the one in a desktop app not yet updated): all.
		Scopes *[]string `json:"scopes"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || !singleLine(name, 100) {
		return httpapi.Invalid(map[string]string{"name": "Give it a name of up to 100 characters, like \"Phone\"."})
	}
	scopes := store.AppScopes
	if in.Scopes != nil {
		var err error
		if scopes, err = store.NormalizeAppScopes(*in.Scopes); err != nil {
			return httpapi.Invalid(map[string]string{"scopes": "Choose at least one of: reading mail (IMAP), sending mail (SMTP), calendars and contacts."})
		}
	}
	// An app password signs in to mail clients without the second factor
	// and outlives the session (not a password change, which revokes every
	// app password): a stolen session alone must not be enough to make one.
	if err := h.checkPassword(ctx, u, in.Password, in.AuthKey, "password"); err != nil {
		return err
	}
	list, err := h.st.ListAppPasswords(ctx, u.ID)
	if err != nil {
		return err
	}
	if len(list) >= 50 {
		return httpapi.BadRequest("too_many", "You have 50 app passwords. Revoke some first.")
	}
	if on, err := h.st.MailApps(ctx, u.ID); err != nil {
		return err
	} else if !on {
		return httpapi.Conflict("mail_apps_off", "Mail apps are turned off for this account. Turn them on in Settings, Encryption first.")
	}
	plain, ap, err := h.a.Auth.CreateAppPassword(ctx, u.ID, name, scopes...)
	if err != nil {
		return err
	}
	// Zero-access storage (docs/E2EE.md): the new app password gets its own
	// key slot, so a mail app signing in with it can open the mailbox.
	// On sign-in v2 the browser holds the keys: it wraps the slot and
	// uploads it (PUT /api/keys/app-slots/{id}).
	if u.AuthVersion < 2 {
		if err := h.addAppSlot(r, u, ap.ID, plain, in.Password); err != nil {
			h.log.Error("app password key slot failed", "user", u.ID, "err", err)
		}
	}
	h.notifyAppPassword(withBrowserLang(r), u, ap)
	httpapi.JSON(w, http.StatusCreated, map[string]any{"appPassword": toAppPasswordDTO(ap), "password": plain})
	return nil
}

// notifyAppPassword tells the user about a new app password by mail: to the
// account's own address and to its confirmed recovery address. Whoever
// learned the account password could make one to keep reading the mailbox
// (it skips the second factor), so the user hears of each one. The mail
// names the app password, what it signs in to and the time only. A failure
// is logged; the app password stays.
func (h *handler) notifyAppPassword(ctx context.Context, u *store.User, ap *store.AppPassword) {
	lang := h.mailLang(ctx, u.ID)
	subject, body := render("apppassword", lang, map[string]string{"email": u.Email, "name": ap.Name, "scopes": scopeText(ap.Scopes, lang),
		"time": mailTime(ap.CreatedAt, lang), "link": strings.TrimSuffix(h.link("/settings/security", nil), "?"), "brand": h.cfg.brand})
	to := []string{u.Email}
	if u.RecoveryEmail != "" && !strings.EqualFold(u.RecoveryEmail, u.Email) {
		to = append(to, u.RecoveryEmail)
	}
	for _, addr := range to {
		if err := h.sendMail(ctx, u, addr, subject, body); err != nil {
			h.log.Warn("app password notice failed", "user", u.ID, "err", err)
		}
	}
}

// scopeText names the scopes of an app password for the notice mail.
func scopeText(scopes []string, lang string) string {
	names := map[string][2]string{ // English, German
		store.ScopeIMAP: {"reading mail (IMAP)", "Mails lesen (IMAP)"},
		store.ScopeSMTP: {"sending mail (SMTP)", "Mails senden (SMTP)"},
		store.ScopeDAV:  {"calendars and contacts (CalDAV, CardDAV)", "Kalender und Kontakte (CalDAV, CardDAV)"},
	}
	i, and := 0, " and "
	if lang == langDE {
		i, and = 1, " und "
	}
	out := make([]string, 0, len(scopes))
	for _, sc := range scopes {
		out = append(out, names[sc][i])
	}
	if len(out) < 2 {
		return strings.Join(out, "")
	}
	return strings.Join(out[:len(out)-1], ", ") + and + out[len(out)-1]
}

func (h *handler) deleteAppPassword(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	if err := h.st.DeleteAppPassword(ctx, u.ID, id); err != nil {
		return err
	}
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "apppassword.delete", Target: itoa(id)})
	httpapi.NoContent(w)
	return nil
}

// ---------------------------------------------------------------- storage

type mailboxUsageDTO struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	SpecialUse string `json:"specialUse"`
	Messages   int64  `json:"messages"`
	Bytes      int64  `json:"bytes"`
}

func (h *handler) storage(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u, err := h.st.UserByID(ctx, httpapi.UserFrom(ctx).ID)
	if err != nil {
		return err
	}
	rows, err := h.st.Reader().QueryContext(ctx, `SELECT m.id, m.name, m.special_use, m.total,
		COALESCE((SELECT sum(size) FROM messages WHERE mailbox_id = m.id), 0)
		FROM mailboxes m WHERE m.user_id = ? ORDER BY m.name`, u.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []mailboxUsageDTO{}
	for rows.Next() {
		var m mailboxUsageDTO
		if err := rows.Scan(&m.ID, &m.Name, &m.SpecialUse, &m.Messages, &m.Bytes); err != nil {
			return err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"usedBytes": u.UsedBytes, "quotaBytes": u.QuotaBytes, "mailboxes": out})
	return nil
}
