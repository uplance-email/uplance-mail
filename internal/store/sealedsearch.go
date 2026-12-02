package store

import (
	"bytes"
	"context"
	"strings"
	"unicode"

	"golang.org/x/text/runes"
	"golang.org/x/text/transform"
	"golang.org/x/text/unicode/norm"

	"uplancemail/internal/crypt"
	"uplancemail/internal/mailmsg"
)

// Search over sealed mail (docs/E2EE.md): the full-text index only has the
// sender and recipients of a sealed message. Subject and preview are
// decrypted in the session; body terms decrypt whole messages, newest first,
// within a budget per search.
const (
	SealedSearchMessages = 2000      // messages decrypted for body terms per search
	SealedSearchBytes    = 200 << 20 // plaintext bytes decrypted for body terms per search
	SealedSearchScan     = 20000     // sealed candidates looked at per search page
)

// SearchField selects the parts of a message a term may match, like the
// columns of the full-text index.
type SearchField uint8

const (
	SearchSubject SearchField = 1 << iota
	SearchSender
	SearchRecipients
	SearchBody
	SearchAttachments

	SearchAll = SearchSubject | SearchSender | SearchRecipients | SearchBody | SearchAttachments
)

// SealedSearch matches terms against sealed messages for one search request,
// with the context's keyring. It is not safe for concurrent use.
type SealedSearch struct {
	s     *Store
	ctx   context.Context
	msgs  int
	bytes int64

	bodyBlob int64 // blob whose body tokens are cached
	body     []string
	atts     []string
}

// NewSealedSearch starts a search; its body budget is SealedSearchMessages
// and SealedSearchBytes.
func (s *Store) NewSealedSearch(ctx context.Context) *SealedSearch {
	return &SealedSearch{s: s, ctx: ctx}
}

// Match reports whether every term of text occurs in one of the fields of
// the sealed message m, with the semantics of the full-text index (word
// prefix, case and diacritics folded). Sender and recipients always work;
// subject and body need the keyring, and body terms only match while the
// budget lasts. An empty text matches.
func (q *SealedSearch) Match(m *Message, text string, fields SearchField) bool {
	terms := SearchTerms(text)
	if len(terms) == 0 {
		return true
	}
	env := m.Envelope()
	var cheap []string
	addrs := func(l []mailmsg.Address) {
		for _, a := range l {
			cheap = append(cheap, tokenize(a.Name)...)
			cheap = append(cheap, tokenize(a.Email)...)
		}
	}
	if fields&SearchSender != 0 {
		addrs(env.From)
	}
	if fields&SearchRecipients != 0 {
		addrs(env.To)
		addrs(env.Cc)
		addrs(env.Bcc)
	}
	if !m.Locked {
		if fields&SearchSubject != 0 {
			cheap = append(cheap, tokenize(m.Subject)...)
		}
		if fields&SearchBody != 0 {
			cheap = append(cheap, tokenize(m.Preview)...) // the start of the body text
		}
	}
	for _, t := range terms {
		if phraseIn(cheap, t) {
			continue
		}
		if fields&(SearchBody|SearchAttachments) == 0 || !q.loadBody(m) {
			return false
		}
		if !(fields&SearchBody != 0 && phraseIn(q.body, t)) && !(fields&SearchAttachments != 0 && phraseIn(q.atts, t)) {
			return false
		}
	}
	return true
}

// Spend takes the decryption of the sealed message m from the search's
// budget, for callers that decrypt it themselves (IMAP SEARCH HEADER). It
// reports false when the budget is used up.
func (q *SealedSearch) Spend(m *Message) bool {
	if q.msgs >= SealedSearchMessages || q.bytes+m.Size > SealedSearchBytes {
		return false
	}
	q.msgs++
	q.bytes += m.Size
	return true
}

// loadBody decrypts m and caches its body and attachment-name tokens.
func (q *SealedSearch) loadBody(m *Message) bool {
	if q.bodyBlob == m.BlobID && q.bodyBlob != 0 {
		return true
	}
	if !m.Sealed {
		return false
	}
	kr, ok := crypt.KeyringFrom(q.ctx, m.UserID)
	if !ok || !q.Spend(m) {
		return false
	}
	b, err := q.s.openSealed(kr, m)
	if err != nil {
		return false
	}
	meta := mailmsg.ParseMeta(bytes.NewReader(b))
	q.bodyBlob, q.body, q.atts = m.BlobID, tokenize(meta.Text), tokenize(strings.Join(meta.AttachmentNames, " "))
	return true
}

// SearchTerms splits text like the full-text index does: each whitespace-
// separated term becomes a phrase of folded words (the last one a prefix).
// Terms without any word character are dropped.
func SearchTerms(text string) [][]string {
	var out [][]string
	for _, f := range strings.Fields(text) {
		if t := tokenize(f); len(t) > 0 {
			out = append(out, t)
		}
	}
	return out
}

// tokenize approximates the index's "unicode61 remove_diacritics 2"
// tokenizer: words of letters and digits, lowercased, without diacritics.
func tokenize(s string) []string {
	if s == "" {
		return nil
	}
	// A Chain keeps state, so each call builds its own.
	fold := transform.Chain(norm.NFD, runes.Remove(runes.In(unicode.Mn)), norm.NFC)
	if folded, _, err := transform.String(fold, s); err == nil {
		s = folded
	}
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r)
	})
}

// phraseIn reports whether the phrase occurs in words: consecutive words,
// the last one matched as a prefix.
func phraseIn(words, phrase []string) bool {
	n := len(phrase)
	for i := 0; i+n <= len(words); i++ {
		ok := true
		for k := 0; k < n-1; k++ {
			if words[i+k] != phrase[k] {
				ok = false
				break
			}
		}
		if ok && strings.HasPrefix(words[i+n-1], phrase[n-1]) {
			return true
		}
	}
	return false
}
