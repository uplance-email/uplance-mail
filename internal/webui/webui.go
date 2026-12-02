// Package webui embeds the built single-page app.
//
// The SPA lives in /web. go:embed cannot reach outside this package's
// directory, so `npm run build` (web/scripts/embed.mjs) copies web/dist/*
// into internal/webui/dist/ after building; run it before `go build` to get
// a binary with the UI inside. Only dist/.gitkeep is committed, which keeps
// `go build` working when the UI has not been built; the HTTP layer then
// serves a placeholder page.
//
// For frontend work nothing needs to be copied: use the Vite dev server
// (npm run dev, proxies /api to the Go server), or start the binary with
// -web-dir web/dist to serve straight from disk.
package webui

import (
	"embed"
	"io/fs"
	"os"
)

//go:embed all:dist
var embedded embed.FS

// FS returns the UI to serve: dir if non-empty (read from disk on every
// request, for development), otherwise the embedded build.
func FS(dir string) fs.FS {
	if dir != "" {
		return os.DirFS(dir)
	}
	sub, err := fs.Sub(embedded, "dist")
	if err != nil {
		panic(err) // the directory is part of the binary
	}
	return sub
}
