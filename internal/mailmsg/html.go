package mailmsg

import (
	"html"
	"strings"
)

// HTMLToText is a small, dependency-free tag stripper used for previews and
// the search index. It is NOT a sanitizer and its output is never rendered as
// HTML.
func HTMLToText(src string) string {
	var b strings.Builder
	b.Grow(len(src) / 2)
	i := 0
	for i < len(src) {
		lt := strings.IndexByte(src[i:], '<')
		if lt < 0 {
			b.WriteString(src[i:])
			break
		}
		b.WriteString(src[i : i+lt])
		i += lt
		if strings.HasPrefix(src[i:], "<!--") {
			end := strings.Index(src[i+4:], "-->")
			if end < 0 {
				break
			}
			i += 4 + end + 3
			continue
		}
		gt := strings.IndexByte(src[i:], '>')
		if gt < 0 {
			break
		}
		name := tagName(src[i+1 : i+gt])
		i += gt + 1
		switch name {
		case "script", "style", "head", "title":
			// Skip everything up to the matching close tag.
			end := indexCloseTag(src[i:], name)
			if end < 0 {
				i = len(src)
				continue
			}
			i += end
		case "br", "p", "/p", "div", "/div", "tr", "/tr", "li", "/li",
			"h1", "h2", "h3", "h4", "/h1", "/h2", "/h3", "/h4",
			"blockquote", "/blockquote", "table", "/table":
			b.WriteByte('\n')
		case "td", "/td", "th", "/th":
			b.WriteByte(' ')
		}
	}
	return strings.TrimSpace(html.UnescapeString(b.String()))
}

// indexCloseTag finds "</name" in s, ignoring ASCII case, without copying s
// (lower-casing the remainder for every tag would be quadratic on hostile
// input).
func indexCloseTag(s, name string) int {
	for off := 0; ; {
		i := strings.Index(s[off:], "</")
		if i < 0 {
			return -1
		}
		off += i
		if rest := s[off+2:]; len(rest) >= len(name) && strings.EqualFold(rest[:len(name)], name) {
			return off
		}
		off += 2
	}
}

func tagName(tag string) string {
	tag = strings.TrimSpace(tag)
	end := len(tag)
	for j := 0; j < len(tag); j++ {
		c := tag[j]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || (c == '/' && j > 0) {
			end = j
			break
		}
	}
	return strings.ToLower(tag[:end])
}
