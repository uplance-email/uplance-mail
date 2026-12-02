package inbound

import (
	"hash/fnv"
	"mime"
	"net/mail"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/emersion/go-message/textproto"

	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
)

// Tokenizer limits: classification must stay cheap on large messages.
const (
	maxTokenText   = 64 << 10 // bytes of body text tokenized
	maxTokens      = 2000     // distinct tokens per message
	maxURLTokens   = 40       // links looked at
	maxRcvdHops    = 6        // Received fields looked at
	minWordLen     = 3
	maxWordLen     = 24
	maxSubjectText = 512
)

var (
	rcvdFromRe = regexp.MustCompile(`(?i)^\s*from\s+([^\s;()]+)`)
	rcvdByRe   = regexp.MustCompile(`(?i)\bby\s+([^\s;()]+)`)
	emailRe    = regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@((?:[a-z0-9-]+\.)+[a-z]{2,63})\b`)
)

// tokens collects distinct tokens in insertion order, up to maxTokens.
type tokens struct {
	seen map[string]struct{}
	list []string
}

func (t *tokens) add(s string) {
	if s == "" || len(t.list) >= maxTokens {
		return
	}
	if _, ok := t.seen[s]; ok {
		return
	}
	t.seen[s] = struct{}{}
	t.list = append(t.list, s)
}

// tokenize turns a message into normalised tokens: words of the subject and
// body text (HTML converted to text), link and sender domains, and a few
// header traits (mailer, Received hops). ownHost is our hostname: Received
// fields we added ourselves are skipped, so a stored message yields the
// same tokens it had at delivery. b may be nil (header only).
func tokenize(h textproto.Header, b *mailmsg.Body, ownHost string) []string {
	t := &tokens{seen: map[string]struct{}{}}
	headerTokens(t, h, ownHost)
	if b != nil {
		bodyTokens(t, b)
	}
	return t.list
}

func headerTokens(t *tokens, h textproto.Header, ownHost string) {
	subj := h.Get("Subject")
	if d, err := wordDecoder.DecodeHeader(subj); err == nil {
		subj = d
	}
	if len(subj) > maxSubjectText {
		subj = subj[:maxSubjectText]
	}
	words(subj, "subj:", t.add)
	if strings.Contains(subj, "!!") || strings.Contains(subj, "$$") {
		t.add("subj:punct")
	}

	if addrs, err := (&mail.AddressParser{WordDecoder: wordDecoder}).ParseList(h.Get("From")); err == nil && len(addrs) > 0 {
		if _, d, err := store.SplitAddress(addrs[0].Address); err == nil {
			t.add("from:" + d)
			t.add("fromorg:" + orgDomain(d))
		}
		n := 0
		words(addrs[0].Name, "fromname:", func(s string) {
			if n < 5 {
				t.add(s)
				n++
			}
		})
	} else {
		t.add("from:invalid")
	}
	if rt := h.Get("Reply-To"); rt != "" {
		if a, err := mail.ParseAddress(rt); err == nil {
			if _, d, err := store.SplitAddress(a.Address); err == nil {
				t.add("replyto:" + orgDomain(d))
			}
		}
	}
	mailer := h.Get("X-Mailer")
	if mailer == "" {
		mailer = h.Get("User-Agent")
	}
	if f := strings.Fields(mailer); len(f) > 0 {
		t.add("mailer:" + normWord(strings.ToLower(f[0])))
	} else {
		t.add("mailer:none")
	}
	if ct := h.Get("Content-Type"); ct != "" {
		mt, params := parseCT(ct)
		t.add("ct:" + mt)
		if cs := params["charset"]; cs != "" {
			t.add("charset:" + strings.ToLower(cs))
		}
	}
	if id := h.Get("Message-Id"); id != "" {
		if i := strings.LastIndexByte(id, '@'); i >= 0 {
			t.add("msgid:" + orgDomain(strings.Trim(id[i+1:], "<> \t")))
		}
	} else {
		t.add("msgid:none")
	}
	hops := 0
	for _, v := range h.Values("Received") {
		if m := rcvdByRe.FindStringSubmatch(v); m != nil && ownHost != "" && strings.EqualFold(strings.TrimSuffix(m[1], "."), ownHost) {
			continue // our own trace field (stored messages only)
		}
		hops++
		if hops > maxRcvdHops {
			continue
		}
		if m := rcvdFromRe.FindStringSubmatch(v); m != nil {
			host := strings.ToLower(strings.Trim(m[1], "[]."))
			if strings.Contains(host, ".") && !isNumericHost(host) && !strings.ContainsAny(host, ":") && !looksLikeIPv4(host) {
				t.add("rcvd:" + orgDomain(host))
			} else {
				t.add("rcvd:ip")
			}
		}
	}
	t.add("hops:" + strconv.Itoa(min(hops, 10)))
}

func looksLikeIPv4(h string) bool {
	return strings.Trim(h, "0123456789.") == ""
}

func bodyTokens(t *tokens, b *mailmsg.Body) {
	text := b.Text
	if strings.TrimSpace(text) == "" && strings.TrimSpace(b.HTML) != "" {
		t.add("html:only")
		html := b.HTML
		if len(html) > 4*maxTokenText {
			html = html[:4*maxTokenText]
		}
		text = mailmsg.HTMLToText(html)
	}
	if len(text) > maxTokenText {
		text = text[:maxTokenText]
	}
	nURL := 0
	addURL := func(raw string) {
		if nURL >= maxURLTokens {
			return
		}
		u, err := url.Parse(strings.TrimSpace(htmlUnescape(raw)))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return
		}
		nURL++
		if u.Scheme == "http" {
			t.add("url:http")
		}
		host := strings.TrimPrefix(strings.ToLower(strings.Trim(u.Hostname(), "[]")), "www.")
		if host == "" {
			return
		}
		if looksLikeIPv4(host) || strings.Contains(host, ":") || isNumericHost(host) {
			t.add("url:ip")
			return
		}
		t.add("url:" + host)
		t.add("urlorg:" + orgDomain(host))
	}
	html := b.HTML
	if len(html) > 4*maxTokenText {
		html = html[:4*maxTokenText]
	}
	for _, m := range anchorRe.FindAllStringSubmatch(html, maxURLTokens) {
		addURL(m[1] + m[2] + m[3])
	}
	text = urlRe.ReplaceAllStringFunc(text, func(s string) string {
		addURL(s)
		return " "
	})
	text = emailRe.ReplaceAllStringFunc(text, func(s string) string {
		if i := strings.LastIndexByte(s, '@'); i >= 0 {
			t.add("email:" + orgDomain(s[i+1:]))
		}
		return " "
	})
	words(text, "", t.add)
	for _, a := range b.Attachments {
		if ext := path.Ext(strings.ToLower(strings.TrimSpace(a.Filename))); ext != "" && len(ext) <= 8 {
			t.add("attach:" + ext)
		}
		if a.ContentType != "" {
			t.add("attachct:" + strings.ToLower(a.ContentType))
		}
	}
}

// words splits s into lowercase words and passes each normalised one with
// the prefix to add.
func words(s, prefix string, add func(string)) {
	start := -1
	flush := func(end int) {
		if start < 0 {
			return
		}
		w := strings.Trim(s[start:end], "-'")
		start = -1
		if w = normWord(strings.ToLower(w)); w != "" {
			add(prefix + w)
		}
	}
	for i, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '$' || r == '\'' || r == '-' {
			if start < 0 {
				start = i
			}
			continue
		}
		flush(i)
	}
	flush(len(s))
}

// normWord normalises one lowercase word: too short words are dropped,
// overly long ones become a length bucket, numbers a length class and
// digits inside words (tracking ids, prices) "#".
func normWord(w string) string {
	n := utf8.RuneCountInString(w)
	if n < minWordLen {
		return ""
	}
	if n > maxWordLen {
		r, _ := utf8.DecodeRuneInString(w)
		return "skip:" + string(r) + ":" + strconv.Itoa(min(n/10*10, 100))
	}
	hasDigit, hasLetter := false, false
	for _, r := range w {
		if unicode.IsDigit(r) {
			hasDigit = true
		} else if unicode.IsLetter(r) {
			hasLetter = true
		}
	}
	if !hasDigit {
		if !hasLetter {
			return ""
		}
		return w
	}
	if !hasLetter {
		return "num:" + strconv.Itoa(min(n, 10))
	}
	var b strings.Builder
	prevHash := false
	for _, r := range w {
		if unicode.IsDigit(r) {
			if !prevHash {
				b.WriteByte('#')
			}
			prevHash = true
			continue
		}
		prevHash = false
		b.WriteRune(r)
	}
	return b.String()
}

func parseCT(v string) (string, map[string]string) {
	mt, params, err := mime.ParseMediaType(v)
	if err != nil {
		return "invalid", nil
	}
	return mt, params
}

// tokenHash is the stored form of a token.
func tokenHash(s string) int64 {
	h := fnv.New64a()
	h.Write([]byte(s))
	return int64(h.Sum64())
}

func hashTokens(toks []string) []int64 {
	out := make([]int64, len(toks))
	for i, s := range toks {
		out[i] = tokenHash(s)
	}
	return out
}
