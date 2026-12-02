package imap

import (
	"context"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/store"
)

// SetAuthRecheck shortens the IDLE credential re-check for tests.
func SetAuthRecheck(d time.Duration) (restore func()) {
	old := authRecheck
	authRecheck = d
	return func() { authRecheck = old }
}

// SetLoadBatch shrinks the message batches of FETCH, SEARCH and polling.
func SetLoadBatch(n int) (restore func()) {
	old := loadBatch
	loadBatch = n
	return func() { loadBatch = old }
}

// SetPreAuthTimeout shortens the time a connection has to log in. It
// applies to servers started afterwards.
func SetPreAuthTimeout(d time.Duration) (restore func()) {
	old := preAuthTimeout
	preAuthTimeout = d
	return func() { preAuthTimeout = old }
}

// HeaderSearch evaluates SEARCH HEADER key value on m with the budget ss
// (nil = a fresh one), as a connection of a's IMAP server would.
func HeaderSearch(ctx context.Context, a *app.App, ss *store.SealedSearch, m *store.Message, key, value string) (bool, error) {
	e := &evaluator{s: &session{a: a}, ctx: ctx, ss: ss}
	return e.header(m, key, value)
}
