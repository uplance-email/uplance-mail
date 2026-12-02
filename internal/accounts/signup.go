package accounts

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"uplancemail/internal/accountnum"
	"uplancemail/internal/aliases"
	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/keyring"
	"uplancemail/internal/legal/terms"
	"uplancemail/internal/paired"
	"uplancemail/internal/referral"
	"uplancemail/internal/store"
)

// ---------------------------------------------------------------- signup

type signupConfigDTO struct {
	Enabled          bool     `json:"enabled"`
	Domains          []string `json:"domains"`
	TurnstileSiteKey string   `json:"turnstileSiteKey"` // "" = no captcha
	// CaptchaURL is the captcha origin's page the sign-up page frames
	// (captcha.go); "" with a site key = the inline mode (development only).
	CaptchaURL string `json:"captchaUrl"`
	TermsURL   string `json:"termsUrl"`
	// TermsVersion is the version of the terms a sign-up accepts now
	// (internal/legal/terms); the browser sends it back with the sign-up.
	TermsVersion      string `json:"termsVersion"`
	MinPasswordLength int    `json:"minPasswordLength"`
	MinLocalLength    int    `json:"minLocalLength"`
	MaxLocalLength    int    `json:"maxLocalLength"`
	// KDF is the master-key derivation of sign-up v2 (docs/E2EE.md).
	KDF crypt.KDF `json:"kdf"`
	// Paired maps an offered domain to the partner address domain the new
	// account gets as well (internal/paired), e.g. "uplance.email":
	// "uplance.cloud". Only pairs whose partner is a domain here.
	Paired map[string]string `json:"paired"`
}

const (
	minLocal = 3
	maxLocal = 32
)

// Signup local parts: letters, digits, dot, dash, underscore; start with a
// letter or digit, end with one; no "..". Stricter than store.ValidNewLocalPart,
// which (like this) refuses "+": a "+" is subaddressing (reason "not_allowed").
var signupLocalRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`)

func validSignupLocal(s string) bool {
	return len(s) >= minLocal && len(s) <= maxLocal && signupLocalRe.MatchString(s) && !strings.Contains(s, "..") &&
		store.ValidNewLocalPart(s)
}

func (h *handler) signupDomains(ctx context.Context) ([]string, error) {
	all, err := h.st.ListDomains(ctx, 0)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, d := range all {
		if d.Kind == store.DomainPlatform && d.SignupOpen && d.Verified() {
			out = append(out, d.Name)
		}
	}
	// The newer domain of a pair (the second name, e.g. uplance.email in
	// uplance.cloud:uplance.email) is offered first: the page picks the
	// first one.
	pairs := paired.Load(h.a.Cfg)
	// ... and only once its backfill has completed (paired.SignupBlocked).
	open := out[:0]
	for _, d := range out {
		if blocked, err := pairs.SignupBlocked(ctx, h.st, d); err != nil {
			return nil, err
		} else if !blocked {
			open = append(open, d)
		}
	}
	out = open
	sort.SliceStable(out, func(i, j int) bool { return pairs.Newer(out[i]) && !pairs.Newer(out[j]) })
	return out, nil
}

// pairedDomains maps each offered domain to its partner, where that is a
// verified domain here.
func (h *handler) pairedDomains(ctx context.Context) (map[string]string, error) {
	out := map[string]string{}
	pairs := paired.Load(h.a.Cfg)
	if pairs.Len() == 0 {
		return out, nil
	}
	all, err := h.st.ListDomains(ctx, 0)
	if err != nil {
		return nil, err
	}
	verified := map[string]bool{}
	for _, d := range all {
		verified[d.Name] = d.Verified()
	}
	for _, p := range pairs.List() {
		if verified[p[0]] && verified[p[1]] {
			out[p[0]], out[p[1]] = p[1], p[0]
		}
	}
	return out, nil
}

// signupEnabled is store.SignupEnabled, except that production never offers
// sign-up without a human check (see newHandler).
func (h *handler) signupEnabled(ctx context.Context) (bool, error) {
	if h.captchaMissing {
		return false, nil
	}
	return h.st.SignupEnabled(ctx)
}

func (h *handler) signupConfig(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	enabled, err := h.signupEnabled(ctx)
	if err != nil {
		return err
	}
	domains, err := h.signupDomains(ctx)
	if err != nil {
		return err
	}
	pairs, err := h.pairedDomains(ctx)
	if err != nil {
		return err
	}
	dto := signupConfigDTO{Enabled: enabled && len(domains) > 0, Domains: domains, TermsURL: h.cfg.termsURL, TermsVersion: terms.Version,
		MinPasswordLength: auth.MinPasswordLength, MinLocalLength: minLocal, MaxLocalLength: maxLocal, KDF: h.a.Keys.KDF(), Paired: pairs}
	if h.captcha != nil {
		dto.TurnstileSiteKey = h.cfg.turnstileSiteKey
		dto.CaptchaURL = h.captchaURL()
	}
	httpapi.JSON(w, http.StatusOK, dto)
	return nil
}

// availability explains why an address cannot be registered ("" = it can).
func (h *handler) availability(ctx context.Context, local, domain string, domains []string) (string, error) {
	ok := false
	for _, d := range domains {
		ok = ok || d == domain
	}
	switch {
	case !ok:
		return "domain", nil
	case strings.Contains(local, store.SubaddressSeparator):
		return "not_allowed", nil
	case !validSignupLocal(local):
		return "invalid", nil
	}
	if reserved, err := h.st.IsReservedName(ctx, local); err != nil {
		return "", err
	} else if reserved {
		return "reserved", nil
	}
	var one int
	err := h.st.Reader().QueryRowContext(ctx, `SELECT 1 FROM addresses a JOIN domains d ON d.id = a.domain_id
		WHERE d.name = ? AND a.local_part = ?`, domain, local).Scan(&one)
	if err == nil {
		return "taken", nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if issued, err := aliases.Issued(ctx, h.st, local+"@"+domain); err != nil {
		return "", err
	} else if issued { // a deleted hide-my-email alias is never given out again
		return "taken", nil
	}
	// On a paired domain the name must be free on the partner too: the
	// account gets both addresses (internal/paired).
	if conflict, err := paired.Load(h.a.Cfg).Conflict(ctx, h.st, local, domain, 0); err != nil {
		return "", err
	} else if conflict {
		return "taken", nil
	}
	return "", nil
}

var reasonText = map[string]string{
	"domain":      "Pick one of the offered domains.",
	"invalid":     "Use 3 to 32 letters, numbers, dots, dashes or underscores, starting and ending with a letter or number.",
	"not_allowed": "\"+\" is not allowed in an address: it is used for name+tag addresses.",
	"reserved":    "This name is reserved.",
	"taken":       "This address is already taken.",
}

func (h *handler) signupCheck(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	if err := h.limit(ctx, "accounts:check:"+auth.ClientKey(h.api.ClientIP(r)), limitCheck, true); err != nil {
		return err
	}
	q := r.URL.Query()
	local := strings.ToLower(strings.TrimSpace(q.Get("localPart")))
	domain := strings.ToLower(strings.TrimSpace(q.Get("domain")))
	domains, err := h.signupDomains(ctx)
	if err != nil {
		return err
	}
	reason, err := h.availability(ctx, local, domain, domains)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"available": reason == "", "reason": reason, "message": reasonText[reason]})
	return nil
}

type signupIn struct {
	LocalPart     string `json:"localPart"`
	Domain        string `json:"domain"`
	DisplayName   string `json:"displayName"`
	RecoveryEmail string `json:"recoveryEmail"`
	CaptchaToken  string `json:"captchaToken"`
	AcceptTerms   bool   `json:"acceptTerms"`
	// TermsVersion is the version of the terms the page showed (the
	// sign-up config's); "" from an older page means the current one.
	TermsVersion string `json:"termsVersion"`
	// ReferralCode is the invite code of an opened /r/<code> link
	// (internal/referral); an unknown one is ignored.
	ReferralCode string `json:"referralCode"`
	// Sign-up v2 (docs/E2EE.md), the only kind: the browser's auth key, its
	// salt and the KDF from the sign-up config. The browser then makes the
	// account key (POST /api/keys/setup). A password is never sent.
	AuthKey []byte          `json:"authKey"`
	Salt    []byte          `json:"salt"`
	KDF     json.RawMessage `json:"kdf"`
}

func (h *handler) signup(w http.ResponseWriter, r *http.Request) error {
	ctx := withBrowserLang(r)
	var in signupIn
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	enabled, err := h.signupEnabled(ctx)
	if err != nil {
		return err
	}
	domains, err := h.signupDomains(ctx)
	if err != nil {
		return err
	}
	if !enabled || len(domains) == 0 {
		return &httpapi.Error{Status: http.StatusForbidden, Code: "signup_disabled", Message: "Sign-up is closed right now."}
	}
	ip := h.api.ClientIP(r)
	key := auth.ClientKey(ip)
	if err := h.limit(ctx, "accounts:signup_try:"+key, limitSignupTry, true); err != nil {
		return err
	}

	local := strings.ToLower(strings.TrimSpace(in.LocalPart))
	domain := strings.ToLower(strings.TrimSpace(in.Domain))
	name := strings.TrimSpace(in.DisplayName)
	fields := map[string]string{}
	codes := map[string]string{}
	reason, err := h.availability(ctx, local, domain, domains)
	if err != nil {
		return err
	}
	if reason == "domain" {
		fields["domain"] = reasonText[reason]
	} else if reason != "" {
		fields["localPart"] = reasonText[reason]
	}
	// Sign-up v2 only (docs/E2EE.md): the password stays in the browser,
	// which checks its rules. A request with a password and no auth key (a
	// page from before v2, a script) makes no account: new accounts are
	// never on sign-in v1.
	if len(in.AuthKey) == 0 {
		h.log.Info("sign-up refused", "reason", "needs_v2")
		return httpapi.BadRequest("needs_v2", "This page is out of date. Reload it and sign up again.")
	}
	if len(in.AuthKey) != 32 || len(in.Salt) != 16 {
		fields["password"] = "Your browser sent an incomplete sign-up. Reload the page and try again."
	} else if len(in.KDF) > 0 {
		if k, err := crypt.ParseKDF(string(in.KDF)); err != nil || k != h.a.Keys.KDF() {
			fields["password"] = "Your browser used old settings. Reload the page and try again."
		}
	}
	if !singleLine(name, 100) {
		fields["displayName"] = "Use at most 100 characters on one line."
	}
	recovery := ""
	if strings.TrimSpace(in.RecoveryEmail) != "" {
		var ok bool
		if recovery, ok = normEmail(in.RecoveryEmail); !ok {
			fields["recoveryEmail"] = "This is not a valid email address."
		} else if recovery == local+"@"+domain || recovery == h.st.PartnerAddressOf(local+"@"+domain) {
			// The paired partner address belongs to the same account.
			fields["recoveryEmail"] = "Use an address outside this account."
		}
	}
	if !in.AcceptTerms {
		fields["acceptTerms"] = "Please accept the terms."
	} else if v := strings.TrimSpace(in.TermsVersion); v != "" && v != terms.Version {
		// The terms changed while the page was open: what was accepted is
		// not what we would store as accepted.
		fields["acceptTerms"] = "The terms of use have changed. Reload the page and read them again."
	}
	if len(fields) > 0 {
		if fields["localPart"] == reasonText["taken"] && len(fields) == 1 {
			return httpapi.Conflict("address_taken", reasonText["taken"])
		}
		// 4xx answers are not in the access log at the default level: a
		// refused sign-up says why, by field name only (no input).
		h.log.Info("sign-up refused", "reason", "validation_failed", "fields", fieldNames(fields))
		return httpapi.Invalid(fields).WithCodes(codes)
	}

	if h.captcha != nil {
		if in.CaptchaToken == "" {
			h.log.Info("sign-up refused", "reason", "captcha_required")
			return httpapi.BadRequest("captcha_required", "Please complete the check that you are human.")
		}
		vctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		ok, err := h.captcha.Verify(vctx, in.CaptchaToken)
		cancel()
		if err != nil {
			h.log.Warn("turnstile verification failed", "err", err)
			return &httpapi.Error{Status: http.StatusServiceUnavailable, Code: "captcha_unavailable", Message: "The human check could not be verified. Try again."}
		}
		if !ok {
			h.log.Info("sign-up refused", "reason", "captcha_failed")
			return httpapi.BadRequest("captcha_failed", "The human check failed. Please try again.")
		}
	}

	perIP := auth.Limit{Max: h.settingInt(ctx, "accounts.signup.per_ip_day", h.cfg.signupPerIPDay), Window: 24 * time.Hour}
	global := auth.Limit{Max: h.settingInt(ctx, "accounts.signup.per_hour", h.cfg.signupPerHour), Window: time.Hour}
	if perIP.Max == 0 || global.Max == 0 {
		return &httpapi.Error{Status: http.StatusForbidden, Code: "signup_disabled", Message: "Sign-up is closed right now."}
	}
	// Both limits are taken before the account is made (and given back if
	// it is not): checked first and counted afterwards, sign-ups sent
	// together all passed them.
	undoIP, ok := h.a.Auth.Take("accounts:signup:"+key, perIP)
	if !ok {
		return &auth.RateLimitedError{RetryAfter: perIP.Window}
	}
	undoGlobal, ok := h.a.Auth.Take("accounts:signup_global", global)
	if !ok {
		undoIP()
		return &auth.RateLimitedError{RetryAfter: global.Window}
	}
	undo := func() { undoIP(); undoGlobal() }

	tierID := int64(h.settingInt(ctx, "accounts.signup.tier_id", 0))
	email := local + "@" + domain
	p := store.CreateUserParams{Email: email, DisplayName: name, TierID: tierID,
		AuthSalt: in.Salt, AuthKDF: h.a.Keys.KDF().String(), AuthVerifier: crypt.Verifier(in.AuthKey)}
	cr := auth.Credentials{AuthKey: in.AuthKey}
	// The accepted terms version is stored with the account, in the same
	// transaction: no account without its proof of acceptance.
	var u *store.User
	err = h.st.Write(ctx, func(tx *store.Tx) error {
		var err error
		if u, err = tx.CreateUser(ctx, p); err != nil {
			return err
		}
		return tx.RecordTermsAcceptance(ctx, u.ID, terms.Version, time.Now())
	})
	if errors.Is(err, store.ErrExists) {
		undo()
		return httpapi.Conflict("address_taken", reasonText["taken"])
	} else if err != nil {
		undo()
		return err
	}
	// The store gave the account the partner address of a paired domain too
	// (internal/store/paired.go).
	detail := map[string]any{"userAgent": truncate(r.UserAgent(), 200)}
	if partner := h.st.PartnerAddressOf(email); partner != "" {
		if pu, err := h.st.UserByEmail(ctx, partner); err == nil && pu.ID == u.ID {
			detail["paired"] = partner
		}
	}
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "account.signup", Target: email, Detail: detail})
	// Never fails the sign-up: an unknown code or a refused self-referral
	// is silent.
	referral.Attach(ctx, h.a, referral.Signup{Code: in.ReferralCode, User: u, Recovery: recovery,
		SignedIn: httpapi.UserFrom(r.Context())})

	if recovery != "" {
		if err := h.sendRecoveryConfirm(ctx, u, recovery); err != nil {
			h.log.Warn("recovery confirmation mail failed", "user", u.ID, "err", err)
		}
	}
	// Signed in by account number, which works whatever the email sign-in
	// switch says; the answer carries it (UserDTO) for the "save your account
	// number" step.
	token, sess, u, err := h.a.Auth.LoginWith(ctx, u.AccountNumber, cr, h.client(r))
	return h.finishLogin(w, r, cr, "", token, sess, u, err)
}

// fieldNames lists the names of a validation answer's fields, sorted.
func fieldNames(fields map[string]string) []string {
	out := make([]string, 0, len(fields))
	for k := range fields {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---------------------------------------------------------------- recovery address

func (h *handler) sendRecoveryConfirm(ctx context.Context, u *store.User, addr string) error {
	token, err := h.newToken(ctx, "recovery", u.ID, addr, recoveryTTL)
	if err != nil {
		return err
	}
	link := h.link("/verify", url.Values{"type": {"recovery"}, "token": {token}})
	subject, body := render("recovery", h.mailLang(ctx, u.ID), map[string]string{"email": u.Email, "link": link, "brand": h.cfg.brand})
	return h.sendMail(ctx, u, addr, subject, body)
}

func (h *handler) recoveryEmailConfirm(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Token string `json:"token"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := h.limit(ctx, "accounts:token:"+auth.ClientKey(h.api.ClientIP(r)), limitResetClient, true); err != nil {
		return err
	}
	uid, addr, err := h.useToken(ctx, "recovery", in.Token)
	if err != nil {
		return err
	}
	if err := h.st.UpdateUser(ctx, uid, store.UserUpdate{RecoveryEmail: &addr}); err != nil {
		return err
	}
	h.audit(ctx, store.AuditEntry{UserID: uid, Action: "account.recovery_email.confirm", Target: addr})
	httpapi.JSON(w, http.StatusOK, map[string]string{"address": addr})
	return nil
}

// ---------------------------------------------------------------- password change

func (h *handler) changePassword(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u, sess := httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx)
	var in struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
		// Sign-in v2 (docs/E2EE.md): the browser derived both auth keys and
		// re-wrapped the generations it holds under the new password.
		OldAuthKey []byte              `json:"oldAuthKey"`
		NewAuthKey []byte              `json:"newAuthKey"`
		NewSalt    []byte              `json:"newSalt"`
		Slots      []keyring.SlotInput `json:"slots"`
		// Setup: the next key generation, made in the browser, when the
		// active one was made after someone else set the password
		// (keyring.Material.ActiveByOther).
		Setup *keyring.SetupInput `json:"setup"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := h.checkPassword(ctx, u, in.CurrentPassword, in.OldAuthKey, "currentPassword"); err != nil {
		return err
	}
	if u.AuthVersion >= 2 {
		if len(in.NewAuthKey) != 32 || len(in.NewSalt) != 16 {
			return httpapi.Invalid(map[string]string{"newPassword": "Your browser sent an incomplete change. Reload the page and try again."})
		}
		put, err := h.a.Keys.PasswordSlots(ctx, u, in.NewSalt, in.Slots, in.Setup, sess.ID)
		if err != nil {
			return keyError(err)
		}
		if err := h.a.Auth.SetAuthV2(ctx, u.ID, in.NewSalt, h.a.Keys.UserKDF(u).String(), crypt.Verifier(in.NewAuthKey), sess.ID, put); err != nil {
			return keyError(err) // the key changed meanwhile: 409, the browser starts over
		}
		h.a.Keys.ForgetUser(u.ID)
		h.dropTokens(ctx, u.ID, "reset")
		h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "account.password.change"})
		httpapi.NoContent(w)
		return nil
	}
	if len(in.NewAuthKey) > 0 {
		return httpapi.Conflict("not_v2", "Sign in again first.")
	}
	me := httpapi.UserFrom(r.Context())
	if err := auth.ValidatePassword(in.NewPassword, me.Email, me.AccountNumber, me.DisplayName); err != nil {
		return httpapi.InvalidPassword("newPassword", err)
	}
	// Zero-access storage (docs/E2EE.md): open the key generations with the
	// old password first, to wrap them under the new one.
	un, err := h.sessionAndPassword(r, u, in.CurrentPassword)
	if err != nil {
		return err
	}
	if err := h.a.Auth.SetPassword(ctx, u.ID, in.NewPassword, sess.ID); err != nil {
		return err
	}
	if err := h.a.Keys.ChangePassword(ctx, u.ID, un, in.NewPassword); err != nil {
		return fmt.Errorf("re-wrapping the mailbox key under the new password: %w", err)
	}
	h.dropTokens(ctx, u.ID, "reset")
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "account.password.change"})
	httpapi.NoContent(w)
	return nil
}

// checkPassword verifies the account's own credential for a sensitive
// action, rate-limiting wrong guesses per user: the password of a v1
// account, the auth key of a v2 account (docs/E2EE.md).
func (h *handler) checkPassword(ctx context.Context, u *store.User, pw string, authKey []byte, field string) error {
	// The attempt is counted before the password is looked at and taken
	// back when it was right: counted afterwards, guesses sent together all
	// passed the limit, and each of them held a hashing slot that sign-ins
	// were waiting for.
	undo, ok := h.a.Auth.Take("accounts:password:"+itoa(u.ID), limitPassword)
	if !ok {
		return &auth.RateLimitedError{RetryAfter: limitPassword.Window}
	}
	ok, err := auth.VerifyCredential(ctx, u, pw, authKey)
	if err != nil {
		undo()
		return err // busy, or the client is gone
	}
	if ok {
		undo()
		return nil
	}
	return httpapi.Invalid(map[string]string{field: "This is not your current password."}).
		WithCodes(map[string]string{field: "current_password_wrong"})
}

// ---------------------------------------------------------------- password recovery

// maxRecoverAccounts caps the reset mails one request can cause (several
// accounts may share a recovery address).
const maxRecoverAccounts = 5

// POST /api/auth/recover {"identifier"}: the account number, the confirmed
// recovery email or the mailbox address ("email" is the older field name).
// Every account it names that has a confirmed recovery address gets a reset
// link there. The answer is always 204.
func (h *handler) recoverRequest(w http.ResponseWriter, r *http.Request) error {
	ctx := withBrowserLang(r)
	var in struct {
		Identifier string `json:"identifier"`
		Email      string `json:"email"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if strings.TrimSpace(in.Identifier) == "" {
		in.Identifier = in.Email
	}
	if err := h.limit(ctx, "accounts:recover:"+auth.ClientKey(h.api.ClientIP(r)), limitRecoverClient, true); err != nil {
		return err
	}
	ident := strings.TrimSpace(in.Identifier)
	number, isNumber := accountnum.Normalize(ident)
	email, isEmail := normEmail(ident)
	if !isNumber && !isEmail {
		return httpapi.Invalid(map[string]string{"identifier": "Enter your account number or your recovery email address."})
	}
	// The answer is the same whether or not an account matches; the work
	// happens after responding so timing does not tell either.
	httpapi.NoContent(w)
	bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	go func() {
		defer cancel()
		for _, u := range h.recoverAccounts(bg, number, email) {
			h.sendReset(bg, u)
		}
	}()
	return nil
}

// recoverAccounts finds the active accounts with a confirmed recovery
// address that a recovery request names: by account number, or by an email
// address that is their recovery address or their own mailbox address.
func (h *handler) recoverAccounts(ctx context.Context, number, email string) []*store.User {
	var found []*store.User
	seen := map[int64]bool{}
	add := func(u *store.User) {
		if u != nil && !seen[u.ID] && u.Status == store.UserActive && u.RecoveryEmail != "" && len(found) < maxRecoverAccounts {
			seen[u.ID] = true
			found = append(found, u)
		}
	}
	if number != "" {
		u, _ := h.a.Auth.ResolveLogin(ctx, number, true)
		add(u)
		return found
	}
	if list, err := h.st.UsersByRecoveryEmail(ctx, email, maxRecoverAccounts); err == nil {
		for _, u := range list {
			add(u)
		}
	} else {
		h.log.Warn("recovery lookup failed", "err", err)
	}
	u, _ := h.a.Auth.ResolveLogin(ctx, email, false) // the mailbox address, as mail apps sign in
	add(u)
	return found
}

func (h *handler) sendReset(ctx context.Context, u *store.User) {
	bucket := "accounts:recover_user:" + itoa(u.ID)
	if err := h.limit(ctx, bucket, limitRecoverUser, true); err != nil {
		h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "account.password.reset_throttled"})
		return
	}
	token, err := h.newToken(ctx, "reset", u.ID, "", resetTTL)
	if err != nil {
		h.log.Warn("reset token failed", "err", err)
		return
	}
	link := h.link("/reset", url.Values{"token": {token}})
	subject, body := render("reset", h.mailLang(ctx, u.ID), map[string]string{"email": u.Email, "link": link, "brand": h.cfg.brand})
	if err := h.sendMail(ctx, u, u.RecoveryEmail, subject, body); err != nil {
		h.log.Warn("reset mail failed", "user", u.ID, "err", err)
		return
	}
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "account.password.reset_requested"})
}

// recoverTokenCheck answers POST /api/auth/recover/token {token}.
func (h *handler) recoverTokenCheck(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Token string `json:"token"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	token := in.Token
	if err := h.limit(ctx, "accounts:token:"+auth.ClientKey(h.api.ClientIP(r)), limitResetClient, true); err != nil {
		return err
	}
	uid, _, err := h.peekToken(ctx, "reset", token)
	if err != nil {
		return err
	}
	u, err := h.st.UserByID(ctx, uid)
	if err != nil {
		return errBadToken
	}
	// The account number too: whoever holds the link may set the password
	// and sign in anyway, and someone who forgot the number learns it here.
	// Sign-in v2 (docs/E2EE.md): the browser derives the new password's keys
	// with kdf and opens a recovery slot with the recovery key, if given.
	recovery, err := h.a.Keys.RecoverySlots(ctx, u.ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"email": u.Email, "accountNumber": u.AccountNumber,
		"userId": u.ID, "kdf": h.a.Keys.KDF(), "recovery": recovery})
	return nil
}

// errResetNeedsV2 answers the v1 reset form (a password, no authKey) for an
// account on sign-in v2.
var errResetNeedsV2 = httpapi.Conflict("reset_needs_v2", "This page is out of date. Reload it and set the new password again.")

func (h *handler) recoverReset(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Token    string `json:"token"`
		Password string `json:"password"`
		// RecoveryKey (optional) keeps the encrypted mail readable
		// (docs/E2EE.md). Without it the account gets a new key generation,
		// and older mail stays locked until the old password or the
		// recovery key is entered (POST /api/keys/unlock).
		RecoveryKey string `json:"recoveryKey"`
		// Sign-in v2 instead of Password (and RecoveryKey): the new auth key
		// and salt, and the generations the browser opened with the
		// recovery key, re-wrapped under the new password.
		AuthKey []byte              `json:"authKey"`
		Salt    []byte              `json:"salt"`
		Slots   []keyring.SlotInput `json:"slots"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	ip := h.api.ClientIP(r)
	if err := h.limit(ctx, "accounts:token:"+auth.ClientKey(ip), limitResetClient, true); err != nil {
		return err
	}
	if len(in.AuthKey) > 0 {
		return h.recoverResetV2(w, r, in.Token, in.AuthKey, in.Salt, in.Slots)
	}
	// The length and the common-password rules first (they need no token);
	// the account's own words once the link names the account.
	if err := auth.ValidatePassword(in.Password); err != nil {
		return httpapi.InvalidPassword("password", err)
	}
	// The v1 reset (the server hashes the password) never applies to an
	// account on sign-in v2: that would move it back to v1 (docs/E2EE.md).
	// Answered before the link is used up; the current page sends an authKey.
	peeked, _, err := h.peekToken(ctx, "reset", in.Token)
	if err != nil {
		return err
	}
	pu, err := h.st.UserByID(ctx, peeked)
	if err != nil {
		return errBadToken
	} else if pu.AuthVersion >= 2 {
		return errResetNeedsV2
	}
	if err := auth.ValidatePassword(in.Password, pu.Email, pu.AccountNumber, pu.DisplayName); err != nil {
		return httpapi.InvalidPassword("password", err)
	}
	// A wrong recovery key is answered before the link is used up, so the
	// user can correct it (or leave it out).
	var un []crypt.Unlocked
	if strings.TrimSpace(in.RecoveryKey) != "" {
		un, err = h.a.Keys.UnlockRecovery(ctx, peeked, in.RecoveryKey)
		if err != nil && !errors.Is(err, keyring.ErrNoSlot) {
			return err
		}
		if len(un) == 0 {
			h.audit(ctx, store.AuditEntry{UserID: peeked, Action: "keys.unlock_failed", Detail: map[string]any{"method": "recovery_key"}})
			return httpapi.Invalid(map[string]string{"recoveryKey": "This recovery key does not open your mailbox."})
		}
	}
	uid, _, err := h.useToken(ctx, "reset", in.Token)
	if err != nil {
		return err
	}
	u, err := h.st.UserByID(ctx, uid)
	if err != nil || u.Status != store.UserActive || peeked != uid {
		return errBadToken
	}
	// Recovery: whoever knew the old password may have created app passwords
	// or sessions, so all of them go along with it. Should the account have
	// moved to v2 meanwhile, the store refuses the v1 hash (ErrAuthV2).
	if err := h.a.Auth.ResetPassword(ctx, uid, in.Password); errors.Is(err, store.ErrAuthV2) {
		return errResetNeedsV2
	} else if err != nil {
		return err
	}
	recoveryKey, err := h.a.Keys.Reset(ctx, u, in.Password, un)
	if err != nil {
		return fmt.Errorf("mailbox key after password reset: %w", err)
	}
	h.dropTokens(ctx, uid, "reset")
	h.audit(ctx, store.AuditEntry{UserID: uid, Action: "account.password.reset",
		Detail: map[string]any{"recoveryKeyUsed": len(un) > 0, "newKeyGeneration": recoveryKey != ""}})
	// With two-factor authentication on, the new password is only the first
	// step: finishLogin then answers the second-factor challenge instead of a
	// session. A password reset never turns 2FA off.
	token, sess, u, err := h.a.Auth.Login(ctx, u.AccountNumber, in.Password, h.client(r))
	return h.finishLogin(w, r, auth.Credentials{Password: in.Password}, recoveryKey, token, sess, u, err)
}

// recoverResetV2 is the reset by email link for sign-in v2 (docs/E2EE.md):
// the account gets the browser's new credential; the generations the
// browser opened with the recovery key keep their mail. When the active one
// is not among them, the browser makes the next generation after the
// sign-in (keyring.Material.NeedsSetup).
func (h *handler) recoverResetV2(w http.ResponseWriter, r *http.Request, tokenIn string, authKey, salt []byte, slots []keyring.SlotInput) error {
	ctx := r.Context()
	if len(authKey) != 32 || len(salt) != 16 {
		return httpapi.Invalid(map[string]string{"password": "Your browser sent an incomplete reset. Reload the page and try again."})
	}
	// Bad slots are answered before the link is used up.
	peeked, _, err := h.peekToken(ctx, "reset", tokenIn)
	if err != nil {
		return err
	}
	pu, err := h.st.UserByID(ctx, peeked)
	if err != nil {
		return errBadToken
	}
	put, err := h.a.Keys.ResetSlots(ctx, pu, salt, slots)
	if err != nil {
		return keyError(err)
	}
	uid, _, err := h.useToken(ctx, "reset", tokenIn)
	if err != nil {
		return err
	}
	u, err := h.st.UserByID(ctx, uid)
	if err != nil || u.Status != store.UserActive || peeked != uid {
		return errBadToken
	}
	// Recovery: whoever knew the old password may have created app passwords
	// or sessions, so all of them go along with it.
	if err := h.a.Auth.ResetAuthV2(ctx, uid, salt, h.a.Keys.KDF().String(), crypt.Verifier(authKey), put); err != nil {
		return keyError(err)
	}
	h.a.Keys.ForgetUser(uid)
	h.dropTokens(ctx, uid, "reset")
	h.audit(ctx, store.AuditEntry{UserID: uid, Action: "account.password.reset",
		Detail: map[string]any{"recoveryKeyUsed": len(slots) > 0, "signIn": 2}})
	cr := auth.Credentials{AuthKey: authKey}
	token, sess, u, err := h.a.Auth.LoginWith(ctx, u.AccountNumber, cr, h.client(r))
	return h.finishLogin(w, r, cr, "", token, sess, u, err)
}
