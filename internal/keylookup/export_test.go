package keylookup

import (
	"net/http"
	"testing"

	"uplancemail/internal/app"
)

// FakeWKD serves handler over HTTPS for names (each resolving to a public
// address) and points a's lookup service at it.
func FakeWKD(t testing.TB, a *app.App, handler http.HandlerFunc, names ...string) {
	f := newFakeWKD(t, names...)
	f.handler = handler
	For(a).wkd = f.client()
}
