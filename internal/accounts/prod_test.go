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

	cfg = config.ForTest(t.TempDir(), map[string]string{"UPLANCEMAIL_ACCOUNTS_TURNSTILE_SECRET": "s"})
	cfg.Env = config.EnvProd
	if h := newHandler(&app.App{Cfg: cfg, Log: slog.New(slog.DiscardHandler)}); h.captchaMissing || h.captcha == nil {
		t.Fatal("prod with a captcha secret should allow sign-up")
	}

	// Development keeps working without a captcha.
	if h := newHandler(&app.App{Cfg: config.ForTest(t.TempDir(), nil), Log: slog.New(slog.DiscardHandler)}); h.captchaMissing {
		t.Fatal("dev sign-up closed without captcha")
	}
}
