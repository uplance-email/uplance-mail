package accounts

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/httpapi"
)

// HumanCheck is the sign-up's Cloudflare Turnstile check for other public
// forms (booking pages, internal/booking): the same secret and site key
// (UPLANCEMAIL_ACCOUNTS_TURNSTILE_SECRET / _SITEKEY), the same rules. The
// client's address is never passed to Turnstile.
type HumanCheck struct {
	// SiteKey is handed to the web app; "" = no check (development
	// without a secret).
	SiteKey string
	// FrameURL is the captcha origin's page the form frames, as on the
	// sign-up page; "" = Turnstile inline (development only).
	FrameURL string
	// Closed: production without a secret. A public form that sends mail
	// must stay closed then, as sign-up does.
	Closed bool
	v      captchaVerifier
	log    *slog.Logger
}

// NewHumanCheck reads the sign-up's Turnstile settings. Offline (tests,
// UPLANCEMAIL_OFFLINE=1) a configured secret checks only that a token is
// there; the token "fail" is refused.
func NewHumanCheck(a *app.App, log *slog.Logger) *HumanCheck {
	cfg := loadSettings(a)
	c := &HumanCheck{log: log}
	switch {
	case cfg.turnstileSecret != "" && a.Cfg.Offline():
		c.v, c.SiteKey = offlineCaptcha{}, cfg.turnstileSiteKey
	case cfg.turnstileSecret != "":
		c.v, c.SiteKey = &turnstile{secret: cfg.turnstileSecret, client: &http.Client{Timeout: 10 * time.Second}, log: log}, cfg.turnstileSiteKey
	case !a.Cfg.IsDev():
		c.Closed = true
	}
	if c.v != nil {
		// The sign-up's rule: production frames the captcha from its own
		// origin and never runs Turnstile's script in the mail app's origin.
		site, problem := captchaSiteOf(a, a.Cfg.Getenv(EnvCaptchaHost))
		bindCaptcha(c.v, CaptchaActionBooking, site.hostname, a.Cfg.IsDev())
		switch {
		case problem == "" && site.origin != "":
			c.FrameURL = site.origin + "/turnstile"
		case !a.Cfg.IsDev():
			c.v, c.SiteKey, c.Closed = nil, "", true
		}
	}
	return c
}

// Verify checks a token. Errors are API errors: 400 captcha_required or
// captcha_failed, 503 captcha_unavailable (and 503 captcha_missing while
// Closed).
func (c *HumanCheck) Verify(ctx context.Context, token string) error {
	if c.Closed {
		return &httpapi.Error{Status: http.StatusServiceUnavailable, Code: "captcha_missing", Message: "This form is not available right now."}
	}
	if c.v == nil {
		return nil
	}
	if token == "" {
		return httpapi.BadRequest("captcha_required", "Please complete the check that you are human.")
	}
	vctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	ok, err := c.v.Verify(vctx, token)
	cancel()
	if err != nil {
		if c.log != nil {
			c.log.Warn("turnstile verification failed", "err", err)
		}
		return &httpapi.Error{Status: http.StatusServiceUnavailable, Code: "captcha_unavailable", Message: "The human check could not be verified. Try again."}
	}
	if !ok {
		return httpapi.BadRequest("captcha_failed", "The human check failed. Please try again.")
	}
	return nil
}
