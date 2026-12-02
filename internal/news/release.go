package news

import (
	"context"
	"embed"
	"strings"

	"uplancemail/internal/app"
)

// Release notes: releasenotes/vX.Y.Z.md, one per version, with a "## de"
// and an "## en" part. When the running version differs from the last one
// seen (setting news.release_seen) and has an entry, a DRAFT post "What's
// new in vX.Y.Z" is created from the "## en" part (public news are always in
// English; nothing is published) and the owner gets a Telegram DM with a
// link to /admin/news.

//go:embed releasenotes/*.md
var releaseFS embed.FS

// SettingReleaseSeen holds the last version a draft was considered for.
const SettingReleaseSeen = "news.release_seen"

// versionOf is app.Version; tests replace it.
var versionOf = app.Version

// ReleaseNote is one changelog entry.
type ReleaseNote struct {
	Version string
	DE, EN  string
}

// releaseNote returns the entry for version (with or without "v"), if any.
func releaseNote(version string) (ReleaseNote, bool) {
	v := "v" + strings.TrimPrefix(strings.TrimSpace(version), "v")
	if !validVersion(v) {
		return ReleaseNote{}, false
	}
	b, err := releaseFS.ReadFile("releasenotes/" + v + ".md")
	if err != nil {
		return ReleaseNote{}, false
	}
	n := ReleaseNote{Version: v}
	var cur *string
	var lines []string
	flush := func() {
		if cur != nil {
			*cur = strings.TrimSpace(strings.Join(lines, "\n"))
		}
		lines = nil
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		switch strings.TrimSpace(line) {
		case "## de":
			flush()
			cur = &n.DE
			continue
		case "## en":
			flush()
			cur = &n.EN
			continue
		}
		if cur != nil {
			lines = append(lines, line)
		}
	}
	flush()
	return n, n.EN != ""
}

func validVersion(v string) bool {
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return false
		}
	}
	return true
}

// checkRelease runs at start: a draft for a new version with release notes.
func (s *service) checkRelease(ctx context.Context) error {
	version := versionOf()
	seen, _, err := s.a.Store.GetSetting(ctx, SettingReleaseSeen)
	if err != nil || seen == version {
		return err
	}
	if err := s.a.Store.SetSetting(ctx, SettingReleaseSeen, version); err != nil {
		return err
	}
	note, ok := releaseNote(version)
	if !ok {
		return nil
	}
	title := "What's new in " + note.Version
	in := Input{Title: title, Body: note.EN, Draft: true}
	if f := in.normalize(false, s.cfg); f != nil {
		s.log.Warn("news: release notes do not validate", "version", note.Version, "fields", len(f))
		return nil
	}
	s.mu.Lock()
	id, err := s.insertPost(ctx, in, 0, nil)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	s.log.Info("news: release notes draft created", "version", note.Version, "post", id)
	s.notifyOwner("Entwurf bereit: „" + title + "“\nPrüfen und veröffentlichen: " + s.adminURL("/admin/news"))
	return nil
}

func (s *service) adminURL(path string) string {
	return strings.TrimSuffix(s.a.Cfg.PublicURL, "/") + path
}
