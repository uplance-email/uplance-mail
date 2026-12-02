package books

import (
	"context"
	"time"

	"uplancemail/internal/app"
)

// SetTestBackend sends every Stripe call of servers started afterwards to
// url (a fake Stripe) without network retries; the returned func restores
// the defaults. The worker does not run: the tests call RunDue.
func SetTestBackend(url string) func() {
	oldURL, oldRetries, oldNo := testBackendURL, testRetries, noWorker
	testBackendURL, testRetries, noWorker = url, 0, true
	return func() { testBackendURL, testRetries, noWorker = oldURL, oldRetries, oldNo }
}

func svc(a *app.App) *service {
	v, _ := services.Load(a)
	return v.(*service)
}

// SetNow moves the service's clock to t.
func SetNow(a *app.App, t time.Time) { svc(a).skew.Store(int64(time.Until(t))) }

// RunMonth makes the report of a finished month now (false: made before).
func RunMonth(a *app.App, year, month int) (bool, error) {
	return svc(a).runMonth(context.Background(), year, month)
}

// RunDue runs the worker's check now.
func RunDue(a *app.App) error { return svc(a).runDue(context.Background()) }

// Prune runs the worker's pruning now.
func Prune(a *app.App) error { return svc(a).prune(context.Background()) }

// Berlin is the books' time zone.
var Berlin = berlin

// CheckDaily runs the worker's daily threshold check now (once per day).
func CheckDaily(a *app.App) error { return svc(a).checkDaily(context.Background()) }

// Resolved is the number of cached product resolutions.
func Resolved(a *app.App) int { return svc(a).resolved.len() }
