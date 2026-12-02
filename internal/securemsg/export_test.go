package securemsg

import (
	"net/http"
	"time"

	"uplancemail/internal/app"
)

// SetClock replaces the service's clock.
func SetClock(a *app.App, now func() time.Time) { For(a).now = now }

// Dir is where the ciphertexts are kept.
func Dir(a *app.App) string { return For(a).dir }

// SetTryLimit replaces the RAM limit of password tries per link and minute.
func SetTryLimit(a *app.App, n int) { For(a).tries = newRateWindow(n, time.Minute) }

// BodyName is bodyName.
var BodyName = bodyName

// Reply calls the public reply handler directly (r needs its "link" path value).
func Reply(a *app.App, w http.ResponseWriter, r *http.Request) error { return For(a).reply(w, r) }

// FillUploads takes every reply upload slot; the returned func frees them.
func FillUploads(a *app.App) func() {
	s := For(a)
	for range cap(s.uploads) {
		s.uploads <- struct{}{}
	}
	return func() {
		for range cap(s.uploads) {
			<-s.uploads
		}
	}
}
