package billing

import (
	"context"
	"time"

	"uplancemail/internal/app"
)

// SetTestBackend sends every Stripe call of servers started afterwards to
// url (a fake Stripe) without network retries; the returned func restores
// the defaults.
func SetTestBackend(url string) func() {
	oldURL, oldRetries := testBackendURL, testRetries
	testBackendURL, testRetries = url, 0
	return func() { testBackendURL, testRetries = oldURL, oldRetries }
}

func svc(a *app.App) *service {
	v, _ := services.Load(a)
	return v.(*service)
}

// Advance moves the service's clock forward by d.
func Advance(a *app.App, d time.Duration) { svc(a).skew.Add(int64(d)) }

// ProcessOrphans runs the worker's cancellation of deleted accounts' subscriptions now.
func ProcessOrphans(a *app.App) { svc(a).processOrphans(context.Background()) }

// ProcessOrphanSessions runs the worker's settling of deleted accounts' checkouts now.
func ProcessOrphanSessions(a *app.App) { svc(a).processOrphanSessions(context.Background()) }

// Prune runs the worker's pruning now.
func Prune(a *app.App) error { return svc(a).prune(context.Background()) }

// ProcessDeclarations runs the worker's processing of the public forms' declarations now.
func ProcessDeclarations(a *app.App) { svc(a).processDeclarations(context.Background()) }

// HasLink is the free-text check of the public forms.
var HasLink = hasLink

// SetGlobalDeclarationLimit lowers the limit for everyone who is not the
// signed-in holder (tests); it returns the restore.
func SetGlobalDeclarationLimit(max int) func() {
	old := declarationGlobalLimit
	declarationGlobalLimit.Max = max
	return func() { declarationGlobalLimit = old }
}
