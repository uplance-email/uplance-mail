package accounts

import (
	"context"
	"log/slog"
	"testing"

	"uplancemail/internal/app"
	"uplancemail/internal/config"
)

// In production, sign-up without a Turnstile secret stays closed.
func TestProdSignupNeedsCaptcha(t *testing.T) {
	cfg := config.ForTest(t.TempDir(), nil)
	cfg.Env = config.EnvProd
	h := newHandler(&app.App{Cfg: cfg, Log: slog.New(slog.DiscardHandler)})
	if open, err := h.signupEnabled(context.Background()); err != nil || open || !h.captchaMissing {
		t.Fatalf("prod without captcha: open=%v err=%v", open, err)
	}

	// A secret alone is not enough in production: Turnstile would run in the
	// mail app's origin (pre-audit M2). Sign-up stays closed, never open
	// without the captcha.
	cfg = config.ForTest(t.TempDir(), map[string]string{"UPLANCEMAIL_ACCOUNTS_TURNSTILE_SECRET": "s"})
	cfg.Env = config.EnvProd
	cfg.PublicURL = "https://uplance.test"
	if h := newHandler(&app.App{Cfg: cfg, Log: slog.New(slog.DiscardHandler)}); !h.captchaMissing || h.captcha != nil {
		t.Fatal("prod with a captcha secret but no captcha host must keep sign-up closed")
	}
	for _, bad := range []string{"uplance.test", "not a host", cfg.Hostname} {
		c := config.ForTest(t.TempDir(), map[string]string{"UPLANCEMAIL_ACCOUNTS_TURNSTILE_SECRET": "s", EnvCaptchaHost: bad})
		c.Env, c.PublicURL = config.EnvProd, "https://uplance.test"
		if h := newHandler(&app.App{Cfg: c, Log: slog.New(slog.DiscardHandler)}); !h.captchaMissing {
			t.Fatalf("captcha host %q accepted", bad)
		}
	}

	cfg = config.ForTest(t.TempDir(), map[string]string{"UPLANCEMAIL_ACCOUNTS_TURNSTILE_SECRET": "s", EnvCaptchaHost: "captcha.uplance.test"})
	cfg.Env = config.EnvProd
	cfg.PublicURL = "https://uplance.test"
	h = newHandler(&app.App{Cfg: cfg, Log: slog.New(slog.DiscardHandler)})
	if h.captchaMissing || h.captcha == nil || h.captchaURL() != "https://captcha.uplance.test/turnstile" ||
		len(h.captchaSite.parents) != 1 || h.captchaSite.parents[0] != "https://uplance.test" {
		t.Fatalf("prod with a captcha secret and host should allow sign-up: %+v", h.captchaSite)
	}

	// Development keeps working without a captcha.
	if h := newHandler(&app.App{Cfg: config.ForTest(t.TempDir(), nil), Log: slog.New(slog.DiscardHandler)}); h.captchaMissing {
		t.Fatal("dev sign-up closed without captcha")
	}
}
