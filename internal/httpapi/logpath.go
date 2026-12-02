package httpapi

import "strings"

// capabilityPrefixes are public routes whose next path segment is a
// capability: whoever has it (and, for a password link, the password) gets
// in. Such ids stay out of the logs.
var capabilityPrefixes = []string{
	"/api/secure/s/", // a password link's id (internal/securemsg)
}

// LogPath is path as it may be logged: the capability segment of the
// routes above replaced by "…", the rest kept.
func LogPath(path string) string {
	for _, p := range capabilityPrefixes {
		if !strings.HasPrefix(path, p) {
			continue
		}
		rest := path[len(p):]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			return p + "…" + rest[i:]
		}
		return p + "…"
	}
	return path
}
