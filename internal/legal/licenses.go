package legal

import (
	_ "embed"
	"net/http"
)

// licensesGo lists the Go modules in the server binary and the browser's
// davcore.wasm with their licence texts (the /licenses page's server part;
// the web app's part is web/dist/licenses/web.json, written by vite build).
// Regenerate after changing go.mod: go run ./internal/legal/genlicenses
//
//go:generate go run ./genlicenses
//go:embed licenses_go.json
var licensesGo []byte

// getLicenses serves the embedded JSON as is: it only changes with a new
// binary, so clients may keep it for a day.
func (h *handlers) getLicenses(w http.ResponseWriter, r *http.Request) error {
	hd := w.Header()
	hd.Set("Content-Type", "application/json; charset=utf-8")
	hd.Set("Cache-Control", "public, max-age=86400")
	_, err := w.Write(licensesGo)
	return err
}
