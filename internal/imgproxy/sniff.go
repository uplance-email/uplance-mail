package imgproxy

import (
	"bytes"
	"encoding/binary"
	"mime"
	"net/http"
)

// rasterTypes are the http.DetectContentType results we serve.
var rasterTypes = map[string]bool{
	"image/png":    true,
	"image/jpeg":   true,
	"image/gif":    true,
	"image/webp":   true,
	"image/bmp":    true,
	"image/x-icon": true,
}

// sniff returns the type to serve body as, or "" when it is not an image we
// serve. The upstream Content-Type only counts for SVG, which needs both.
func sniff(body []byte, upstream string) string {
	if t := http.DetectContentType(body); rasterTypes[t] {
		return t
	}
	if isAVIF(body) {
		return "image/avif"
	}
	if mt, _, err := mime.ParseMediaType(upstream); err == nil && mt == "image/svg+xml" && looksSVG(body) {
		return "image/svg+xml"
	}
	return ""
}

// isAVIF looks for an ISO BMFF "ftyp" box with brand avif or avis, major or
// compatible.
func isAVIF(b []byte) bool {
	if len(b) < 16 || string(b[4:8]) != "ftyp" {
		return false
	}
	size := int(binary.BigEndian.Uint32(b[:4]))
	if size < 16 || size > len(b) {
		return false
	}
	avif := func(brand []byte) bool { return string(brand) == "avif" || string(brand) == "avis" }
	if avif(b[8:12]) {
		return true
	}
	for i := 16; i+4 <= size; i += 4 { // b[12:16] is the minor version
		if avif(b[i : i+4]) {
			return true
		}
	}
	return false
}

// looksSVG reports whether the document element is <svg>, after an
// optional BOM, XML declaration, comments and a DOCTYPE without internal
// subset (no entity tricks).
func looksSVG(b []byte) bool {
	s := bytes.TrimPrefix(b[:min(len(b), 64<<10)], []byte("\xef\xbb\xbf"))
	for {
		s = bytes.TrimLeft(s, " \t\r\n")
		switch {
		case bytes.HasPrefix(s, []byte("<?")):
			i := bytes.Index(s, []byte("?>"))
			if i < 0 {
				return false
			}
			s = s[i+2:]
		case bytes.HasPrefix(s, []byte("<!--")):
			i := bytes.Index(s, []byte("-->"))
			if i < 0 {
				return false
			}
			s = s[i+3:]
		case bytes.HasPrefix(s, []byte("<!DOCTYPE")):
			i := bytes.IndexByte(s, '>')
			if i < 0 || bytes.IndexByte(s[:i], '[') >= 0 {
				return false
			}
			s = s[i+1:]
		default:
			if len(s) < 5 || !bytes.HasPrefix(s, []byte("<svg")) {
				return false
			}
			switch s[4] {
			case ' ', '\t', '\r', '\n', '>', '/':
				return true
			}
			return false
		}
	}
}
