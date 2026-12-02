package accounts

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/microcosm-cc/bluemonday"

	"uplancemail/internal/app"
	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

type handler struct {
	a       *app.App
	st      *store.Store
	api     *httpapi.Server
	log     *slog.Logger
	cfg     settings
	captcha captchaVerifier // nil = no captcha
	// captchaMissing keeps sign-up closed in production without a Turnstile
	// secret: open sign-up without a human check invites mass registration.
	captchaMissing bool
	// captchaSite is the captcha origin (captcha.go); zero: none set.
	captchaSite captchaSite
	html        *bluemonday.Policy
	now         func() time.Time
}

func newHandler(a *app.App) *handler {
	h := &handler{a: a, st: a.Store, api: a.API, log: a.Log.With("module", "accounts"), cfg: loadSettings(a),
		html: bluemonday.UGCPolicy(), now: time.Now}
	if h.cfg.turnstileSecret != "" {
		if a.Cfg.Offline() {
			h.captcha = offlineCaptcha{}
		} else {
			h.captcha = &turnstile{secret: h.cfg.turnstileSecret, client: &http.Client{Timeout: 10 * time.Second}, log: h.log}
		}
	} else if !a.Cfg.IsDev() {
		h.captchaMissing = true
		h.log.Error("public sign-up is disabled: production requires a Turnstile secret (UPLANCEMAIL_ACCOUNTS_TURNSTILE_SECRET)")
	}
	if h.captcha != nil {
		site, problem := captchaSiteOf(a, a.Cfg.Getenv(EnvCaptchaHost))
		h.captchaSite = site
		bindCaptcha(h.captcha, CaptchaActionSignup, site.hostname, a.Cfg.IsDev())
		switch {
		case problem != "" && a.Cfg.IsDev():
			h.log.Warn("captcha origin not used, Turnstile runs inline (development only): " + problem)
		case problem != "":
			h.captchaMissing, h.captcha = true, nil
			h.log.Error("public sign-up is disabled: " + problem)
		case site.hostname == "" && !a.Cfg.IsDev():
			// Never Turnstile's script in the mail app's origin in production.
			h.captchaMissing, h.captcha = true, nil
			h.log.Error("public sign-up is disabled: production serves the captcha only from an origin of its own; set " +
				EnvCaptchaHost + " (e.g. captcha.uplance.email), with its DNS name and certificate (docs/DEPLOY.md)")
		}
	}
	return h
}

func (h *handler) routes() {
	api := h.api
	h.registerCaptcha()
	h.keyRoutes()
	// signup
	api.Public("GET /api/auth/signup/config", h.signupConfig)
	api.Public("GET /api/auth/signup/check", h.signupCheck)
	api.Public("POST /api/auth/signup", h.signup)
	// password + recovery
	api.User("POST /api/auth/password", h.changePassword)
	api.Public("POST /api/auth/recover", h.recoverRequest)
	// POST only: a token in a query string ends up in access logs.
	api.Public("POST /api/auth/recover/token", h.recoverTokenCheck)
	api.Public("POST /api/auth/recover/reset", h.recoverReset)
	api.Public("POST /api/auth/recover/confirm", h.recoveryEmailConfirm)
	h.setupRoutes() // setup links of accounts made by someone else (setup.go)
	// account
	api.User("GET /api/account", h.getAccount)
	api.User("PATCH /api/account", h.patchAccount)
	api.User("POST /api/account/account-number/confirm", h.confirmAccountNumber)
	h.termsNoticeRoutes()
	api.User("POST /api/account/delete", h.deleteAccount) // POST: it carries the password
	api.User("PUT /api/account/recovery-email", h.setRecoveryEmail)
	api.User("GET /api/account/sessions", h.listSessions)
	api.User("DELETE /api/account/sessions", h.revokeOtherSessions)
	api.User("DELETE /api/account/sessions/{id}", h.revokeSession)
	api.User("GET /api/account/app-passwords", h.listAppPasswords)
	api.User("POST /api/account/app-passwords", h.createAppPassword)
	api.User("DELETE /api/account/app-passwords/{id}", h.deleteAppPassword)
	api.User("GET /api/account/storage", h.storage)
	// settings
	api.User("GET /api/settings/addresses", h.listAddresses)
	api.User("GET /api/settings/identities", h.listIdentities)
	api.User("POST /api/settings/identities", h.saveIdentity)
	api.User("PUT /api/settings/identities/{id}", h.saveIdentity)
	api.User("DELETE /api/settings/identities/{id}", h.deleteIdentity)
	api.User("GET /api/settings/signatures", h.listSignatures)
	api.User("POST /api/settings/signatures", h.saveSignature)
	api.User("PUT /api/settings/signatures/{id}", h.saveSignature)
	api.User("DELETE /api/settings/signatures/{id}", h.deleteSignature)
	api.User("GET /api/settings/vacation", h.getVacation)
	api.User("PUT /api/settings/vacation", h.putVacation)
	api.User("GET /api/settings/forwarding", h.getForwarding)
	api.User("PUT /api/settings/forwarding", h.putForwarding)
	api.User("POST /api/settings/forwarding/resend", h.resendForward)
	api.Public("POST /api/settings/forwarding/confirm", h.confirmForward)
	api.User("GET /api/settings/filters", h.listFilters)
	api.User("POST /api/settings/filters", h.saveFilter)
	api.User("PUT /api/settings/filters/order", h.reorderFilters)
	api.User("PUT /api/settings/filters/{id}", h.saveFilter)
	api.User("DELETE /api/settings/filters/{id}", h.deleteFilter)
	api.User("GET /api/settings/preferences", h.getPreferences)
	api.User("PUT /api/settings/preferences", h.putPreferences)
	api.User("GET /api/settings/connect", h.connectInfo)
	// two-factor authentication (twofa.go)
	h.twoFARoutes()
	// documents the team signs (esign.go)
	h.esignRoutes()
}

// ---------------------------------------------------------------- helpers

// client describes the request for auth: the IP address feeds the
// in-memory rate limits only and is never stored.
func (h *handler) client(r *http.Request) auth.Client {
	return auth.Client{IP: h.api.ClientIP(r), UserAgent: r.UserAgent(), Host: r.Host}
}

func (h *handler) audit(ctx context.Context, e store.AuditEntry) {
	if e.Actor == "" {
		e.Actor = "web"
	}
	if err := h.st.Audit(ctx, e); err != nil {
		h.log.Warn("audit write failed", "action", e.Action, "err", err)
	}
}

// limit fails with a 429 when the bucket is full; hit records an event first.
func (h *handler) limit(ctx context.Context, bucket string, l auth.Limit, hit bool) error {
	if l.Max <= 0 {
		return nil
	}
	if hit {
		// Checked and counted in one step, or parallel requests all pass.
		if _, ok := h.a.Auth.Take(bucket, l); !ok {
			return &auth.RateLimitedError{RetryAfter: l.Window}
		}
		return nil
	}
	ok, err := h.a.Auth.Allow(ctx, bucket, l)
	if err != nil {
		return err
	}
	if !ok {
		return &auth.RateLimitedError{RetryAfter: l.Window}
	}
	if hit {
		return h.a.Auth.Hit(ctx, bucket)
	}
	return nil
}

// settingInt reads an integer instance setting, falling back to def.
func (h *handler) settingInt(ctx context.Context, key string, def int) int {
	if v, ok, err := h.st.GetSetting(ctx, key); err == nil && ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
			return n
		}
	}
	return def
}

func normEmail(s string) (string, bool) {
	l, d, err := store.SplitAddress(strings.TrimSpace(s))
	if err != nil || len(l)+len(d) > 254 {
		return "", false
	}
	return l + "@" + d, true
}

func singleLine(s string, max int) bool {
	return len(s) <= max && !strings.ContainsAny(s, "\r\n\x00")
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

// ---------------------------------------------------------------- tokens

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// newToken stores a single-use token and returns the plain value for the link.
// Earlier unused tokens of the same kind (and, for "forward", the same
// target) are invalidated.
func (h *handler) newToken(ctx context.Context, kind string, userID int64, data string, ttl time.Duration) (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(b[:])
	err := h.st.Write(ctx, func(tx *store.Tx) error {
		now := tx.Now()
		if _, err := tx.ExecContext(ctx, `DELETE FROM accounts_tokens WHERE expires_at < ? OR used_at > 0 AND used_at < ?`,
			now, now-int64(24*time.Hour/time.Millisecond)); err != nil {
			return err
		}
		q := `DELETE FROM accounts_tokens WHERE user_id = ? AND kind = ? AND used_at = 0`
		args := []any{userID, kind}
		if kind == "forward" {
			q += ` AND data = ?`
			args = append(args, data)
		}
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO accounts_tokens (id, kind, user_id, data, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
			tokenHash(token), kind, userID, data, now, now+ttl.Milliseconds())
		return err
	})
	return token, err
}

var errBadToken = httpapi.BadRequest("invalid_token", "This link is invalid or has expired. Request a new one.")

// peekToken looks a token up without using it.
func (h *handler) peekToken(ctx context.Context, kind, token string) (userID int64, data string, err error) {
	if token == "" || len(token) > 200 {
		return 0, "", errBadToken
	}
	err = h.st.Reader().QueryRowContext(ctx, `SELECT user_id, data FROM accounts_tokens
		WHERE id = ? AND kind = ? AND used_at = 0 AND expires_at > ?`, tokenHash(token), kind, h.now().UnixMilli()).Scan(&userID, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", errBadToken
	}
	return userID, data, err
}

// useToken marks a token used, exactly once.
func (h *handler) useToken(ctx context.Context, kind, token string) (userID int64, data string, err error) {
	if token == "" || len(token) > 200 {
		return 0, "", errBadToken
	}
	err = h.st.Write(ctx, func(tx *store.Tx) error {
		now := tx.Now()
		return tx.QueryRowContext(ctx, `UPDATE accounts_tokens SET used_at = ?
			WHERE id = ? AND kind = ? AND used_at = 0 AND expires_at > ? RETURNING user_id, data`,
			now, tokenHash(token), kind, now).Scan(&userID, &data)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", errBadToken
	}
	return userID, data, err
}

func (h *handler) dropTokens(ctx context.Context, userID int64, kind string) {
	err := h.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM accounts_tokens WHERE user_id = ? AND kind = ? AND used_at = 0`, userID, kind)
		return err
	})
	if err != nil {
		h.log.Warn("dropping tokens failed", "err", err)
	}
}

// pendingRecovery returns the address awaiting confirmation, if any.
func (h *handler) pendingRecovery(ctx context.Context, userID int64) string {
	var addr string
	_ = h.st.Reader().QueryRowContext(ctx, `SELECT data FROM accounts_tokens WHERE user_id = ? AND kind = 'recovery'
		AND used_at = 0 AND expires_at > ? ORDER BY created_at DESC LIMIT 1`, userID, h.now().UnixMilli()).Scan(&addr)
	return addr
}

// ---------------------------------------------------------------- system mail

// link builds an absolute URL to a page of the web app.
func (h *handler) link(path string, q url.Values) string {
	base := strings.TrimRight(h.a.Cfg.PublicURL, "/")
	if base == "" {
		base = "https://" + h.a.Cfg.Hostname
	}
	return base + path + "?" + q.Encode()
}

// senderDomain picks the platform domain system mail comes from: the user's
// own if it is a platform domain, else the one of the web app's host
// (store.SystemSenderDomain), else the server's hostname.
func (h *handler) senderDomain(ctx context.Context, userEmail string) string {
	_, dom, _ := store.SplitAddress(userEmail)
	if d, err := h.st.DomainByName(ctx, dom); err == nil && d.Kind == store.DomainPlatform && d.Verified() {
		return d.Name
	}
	if name := h.st.SystemSenderDomain(ctx, h.a.Cfg.PublicURLHost()); name != "" {
		return name
	}
	return h.a.Cfg.Hostname
}

// sendMail queues a plain-text system message to one recipient.
func (h *handler) sendMail(ctx context.Context, u *store.User, to, subject, body string) error {
	from := "noreply@" + h.senderDomain(ctx, u.Email)
	var rnd [12]byte
	_, _ = rand.Read(rnd[:])
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s <%s>\r\n", mime.QEncoding.Encode("utf-8", h.cfg.brand), from)
	fmt.Fprintf(&b, "To: <%s>\r\n", to)
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subject))
	fmt.Fprintf(&b, "Date: %s\r\n", h.now().UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", hex.EncodeToString(rnd[:]), h.a.Cfg.Hostname)
	b.WriteString("Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	qp := quotedprintable.NewWriter(&b)
	_, _ = qp.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n")))
	_ = qp.Close()
	p, err := h.st.PrepareMessage(ctx, &b)
	if err != nil {
		return err
	}
	defer p.Close()
	_, err = h.a.Outbound.Submit(ctx, submit.Submission{Kind: submit.KindSystem, UserID: u.ID, MailFrom: from,
		Rcpts: []string{to}, Message: p, Source: "accounts"})
	return err
}

// ---------------------------------------------------------------- captcha

// captchaVerifier checks a human-check token. The client's IP address is
// deliberately not passed on (Turnstile's remoteip is optional).
type captchaVerifier interface {
	Verify(ctx context.Context, token string) (bool, error)
}

// turnstile checks a token with Cloudflare's siteverify endpoint.
type turnstile struct {
	secret string
	client *http.Client
	url    string       // "" = turnstileVerifyURL (tests use their own)
	log    *slog.Logger // nil = no log
	// action binds a token to its form: the widget is rendered with this
	// action (signup, booking) and siteverify must answer it ("" = any).
	action string
	// hostnames the widget may have run on (the captcha origin); empty =
	// not checked (development, Turnstile inline).
	hostnames []string
	// dev: development mode. Only there do Cloudflare's documented test
	// secrets skip the action and host name checks (their answers carry
	// no action and the host name example.com).
	dev bool
}

// turnstileTestSecrets are Cloudflare's documented Turnstile test secret
// keys (always passes, always fails, token already spent).
var turnstileTestSecrets = map[string]bool{
	"1x0000000000000000000000000000000AA": true,
	"2x0000000000000000000000000000000AA": true,
	"3x0000000000000000000000000000000AA": true,
}

// Turnstile actions of the forms (the web app and the captcha origin's
// page render the widget with them).
const (
	CaptchaActionSignup  = "signup"
	CaptchaActionBooking = "booking"
)

// bindCaptcha binds a Turnstile verifier to a form's action and the
// captcha origin's host name; dev is the development mode (see
// turnstile.dev).
func bindCaptcha(v captchaVerifier, action, hostname string, dev bool) {
	if t, ok := v.(*turnstile); ok {
		t.action, t.dev = action, dev
		if hostname != "" {
			t.hostnames = []string{strings.ToLower(hostname)}
		}
	}
}

const turnstileVerifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

// turnstileSecretCodes are siteverify error codes that mean the server's
// secret is wrong, not the visitor's token: every sign-up fails until
// UPLANCEMAIL_ACCOUNTS_TURNSTILE_SECRET is fixed.
var turnstileSecretCodes = map[string]bool{"missing-input-secret": true, "invalid-input-secret": true}

func (t *turnstile) Verify(ctx context.Context, token string) (bool, error) {
	form := url.Values{"secret": {t.secret}, "response": {token}}
	u := t.url
	if u == "" {
		u = turnstileVerifyURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := t.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	var out struct {
		Success    bool     `json:"success"`
		ErrorCodes []string `json:"error-codes"`
		Action     string   `json:"action"`
		Hostname   string   `json:"hostname"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 64<<10)).Decode(&out); err != nil {
		return false, err
	}
	if out.Success && t.dev && turnstileTestSecrets[t.secret] {
		// Local testing with Cloudflare's test keys (docs/DEPLOY.md);
		// never in production.
		return true, nil
	}
	if out.Success && t.action != "" && out.Action != t.action {
		// A token solved for another form (or none) is not accepted here.
		if t.log != nil {
			t.log.Info("turnstile token for another form refused", "want", t.action, "got", out.Action)
		}
		return false, nil
	}
	if out.Success && len(t.hostnames) > 0 && !slices.Contains(t.hostnames, strings.ToLower(out.Hostname)) {
		if t.log != nil {
			t.log.Info("turnstile token from another host refused", "host", out.Hostname)
		}
		return false, nil
	}
	if !out.Success && t.log != nil {
		// Cloudflare's reason was dropped before, so a refused sign-up left
		// no trace: say which one it was (no token, no visitor data).
		secret := false
		for _, c := range out.ErrorCodes {
			secret = secret || turnstileSecretCodes[c]
		}
		if secret {
			t.log.Error("turnstile refused our secret: every sign-up fails until UPLANCEMAIL_ACCOUNTS_TURNSTILE_SECRET is fixed",
				"codes", out.ErrorCodes)
		} else {
			t.log.Info("turnstile refused a token", "codes", out.ErrorCodes)
		}
	}
	return out.Success, nil
}

// offlineCaptcha stands in for Turnstile when the network is off (tests,
// UPLANCEMAIL_OFFLINE=1): a token must be present; "fail" is refused.
type offlineCaptcha struct{}

func (offlineCaptcha) Verify(_ context.Context, token string) (bool, error) {
	return token != "fail", nil
}
