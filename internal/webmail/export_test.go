package webmail

import (
	"context"
	"testing"

	"uplancemail/internal/app"
)

// RunWorkersOnce plays a fresh start of the module's workers, as after a
// restart: what the database holds is all they know.
func RunWorkersOnce(t testing.TB, a *app.App) {
	t.Helper()
	ctx := context.Background()
	h := newHandlers(a)
	h.recoverOutbox(ctx)
	if _, err := h.processOutbox(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := h.processSnoozes(ctx); err != nil {
		t.Fatal(err)
	}
}
