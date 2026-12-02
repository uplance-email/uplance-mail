package rules

import (
	"bufio"
	"database/sql"
	"errors"
	"mime"
	"regexp"
	"strconv"
	"strings"

	"github.com/emersion/go-message/charset"
	"github.com/emersion/go-message/textproto"

	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
)

var wordDecoder = &mime.WordDecoder{CharsetReader: charset.Reader}

func isNoRows(err error) bool { return errors.Is(err, sql.ErrNoRows) }

// messageView gives filters access to a prepared message; the raw header is
// read only if a condition needs it.
type messageView struct {
	p      *store.Prepared
	hdr    textproto.Header
	hdrSet bool
}

func newMessageView(p *store.Prepared) *messageView { return &messageView{p: p} }

func (v *messageView) meta() *mailmsg.Meta {
	if v.p.Meta == nil {
		return &mailmsg.Meta{}
	}
	return v.p.Meta
}

func (v *messageView) header() *textproto.Header {
	if v.hdrSet {
		return &v.hdr
	}
	v.hdrSet = true
	f, err := v.p.Open()
	if err != nil {
		return &v.hdr
	}
	defer f.Close()
	v.hdr, _ = textproto.ReadHeader(bufio.NewReaderSize(f, 32<<10))
	return &v.hdr
}

// headerValues returns the decoded values of header field key.
func (v *messageView) headerValues(key string) []string {
	raw := v.header().Values(key)
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		if d, err := wordDecoder.DecodeHeader(r); err == nil {
			r = d
		}
		out = append(out, strings.TrimSpace(r))
	}
	return out
}

func addressValues(l ...[]mailmsg.Address) []string {
	var out []string
	for _, as := range l {
		for _, a := range as {
			out = append(out, a.Email)
			if a.Name != "" {
				out = append(out, a.Name, a.Name+" <"+a.Email+">")
			}
		}
	}
	return out
}

// matchFilter evaluates a filter's conditions (all or any).
func matchFilter(f *store.Filter, v *messageView) bool {
	if len(f.Conditions) == 0 {
		return false
	}
	for _, c := range f.Conditions {
		ok := matchCondition(c, v)
		if f.MatchAll && !ok {
			return false
		}
		if !f.MatchAll && ok {
			return true
		}
	}
	return f.MatchAll
}

func matchCondition(c store.FilterCondition, v *messageView) bool {
	m := v.meta()
	switch c.Field {
	case store.FilterFieldSize:
		n, ok := parseSize(c.Value)
		if !ok {
			return false
		}
		switch c.Op {
		case store.FilterOpGreater:
			return v.p.Size > n
		case store.FilterOpLess:
			return v.p.Size < n
		case store.FilterOpIs:
			return v.p.Size == n
		case store.FilterOpIsNot:
			return v.p.Size != n
		}
		return false
	case store.FilterFieldAttachment:
		want := strings.EqualFold(strings.TrimSpace(c.Value), "true") || c.Value == "1" || strings.EqualFold(c.Value, "yes")
		switch c.Op {
		case store.FilterOpIs:
			return m.HasAttachments == want
		case store.FilterOpIsNot:
			return m.HasAttachments != want
		}
		return false
	}
	var values []string
	switch c.Field {
	case store.FilterFieldFrom:
		values = addressValues(m.From)
	case store.FilterFieldTo:
		values = addressValues(m.To, m.Cc)
	case store.FilterFieldSubject:
		values = []string{m.Subject}
	case store.FilterFieldBody:
		values = []string{m.Text}
	case store.FilterFieldHeader:
		values = v.headerValues(strings.TrimSpace(c.Header))
	default:
		return false
	}
	return matchValues(c.Op, c.Value, values)
}

// matchValues applies op to a list of candidate values: a positive operator
// matches if any value does, a negated one if none does.
func matchValues(op, want string, values []string) bool {
	switch op {
	case store.FilterOpNotContains:
		return !matchValues(store.FilterOpContains, want, values)
	case store.FilterOpIsNot:
		return !matchValues(store.FilterOpIs, want, values)
	}
	w := strings.ToLower(strings.TrimSpace(want))
	var re *regexp.Regexp
	if op == store.FilterOpMatches {
		re = globRegexp(w)
	}
	for _, v := range values {
		v = strings.ToLower(strings.TrimSpace(v))
		switch op {
		case store.FilterOpContains:
			if strings.Contains(v, w) {
				return true
			}
		case store.FilterOpIs:
			if v == w {
				return true
			}
		case store.FilterOpStartsWith:
			if strings.HasPrefix(v, w) {
				return true
			}
		case store.FilterOpEndsWith:
			if strings.HasSuffix(v, w) {
				return true
			}
		case store.FilterOpMatches:
			if re.MatchString(v) {
				return true
			}
		case store.FilterOpGreater, store.FilterOpLess:
			a, err1 := strconv.ParseFloat(v, 64)
			b, err2 := strconv.ParseFloat(w, 64)
			if err1 == nil && err2 == nil && (op == store.FilterOpGreater && a > b || op == store.FilterOpLess && a < b) {
				return true
			}
		}
	}
	return false
}

// globRegexp compiles a glob with * and ? (whole-value match).
func globRegexp(glob string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString(`(?s)^`)
	for _, r := range glob {
		switch r {
		case '*':
			b.WriteString(`.*`)
		case '?':
			b.WriteString(`.`)
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString(`$`)
	return regexp.MustCompile(b.String())
}

// parseSize accepts bytes with an optional K/M/G suffix (binary units).
func parseSize(s string) (int64, bool) {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, "B")
	mult := int64(1)
	switch {
	case strings.HasSuffix(s, "K"):
		mult, s = 1<<10, s[:len(s)-1]
	case strings.HasSuffix(s, "M"):
		mult, s = 1<<20, s[:len(s)-1]
	case strings.HasSuffix(s, "G"):
		mult, s = 1<<30, s[:len(s)-1]
	}
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n * mult, true
}
