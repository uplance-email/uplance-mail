package app

import "runtime/debug"

// version is the release version, set at link time by the release build
// (.github/workflows/release.yml):
//
//	go build -ldflags "-X uplancemail/internal/app.version=v1.2.3" ./cmd/uplancemail
//
// Builds without it (Docker/Coolify, go run) fall back to the VCS revision.
var version string

// Version returns the build's version: the release tag set at link time,
// else the VCS revision (12 characters), else "dev".
func Version() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				return s.Value[:12]
			}
		}
	}
	return "dev"
}
