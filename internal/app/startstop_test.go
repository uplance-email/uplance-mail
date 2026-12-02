package app_test

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/config"
)

// startGate, when set, makes the "startgate" module's Start wait for the
// stop: a module still starting when the process is told to stop.
var startGate atomic.Pointer[chan struct{}]

func init() {
	app.Register(app.Module{
		Name: "startgate",
		Start: func(ctx context.Context, _ *app.App) error {
			if ch := startGate.Load(); ch != nil {
				close(*ch)
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		},
	})
}

// A stop while a module is still starting is a clean shutdown, not an error
// (the server answered /api/health before every module had started, and a
// stop in that window ended with "module …: start: context canceled").
func TestStopDuringStartIsClean(t *testing.T) {
	entered := make(chan struct{})
	startGate.Store(&entered)
	defer startGate.Store(nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, err := app.New(ctx, config.ForTest(t.TempDir(), nil), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("Run ended before the module started: %v", err)
	case <-time.After(15 * time.Second):
		t.Fatal("the module's Start was not reached")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("a stop during start ended with an error: %v", err)
		}
	case <-time.After(25 * time.Second):
		t.Fatal("Run did not return after the stop")
	}
}
