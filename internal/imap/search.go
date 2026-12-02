package imap

import (
	"bufio"
	"context"
	"mime"
	"slices"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	gomessage "github.com/emersion/go-message"
	_ "github.com/emersion/go-message/charset" // RFC 2047 words in any charset
	"github.com/emersion/go-message/textproto"

	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
	"uplancemail/internal/third_party/goimap/imapserver"
)

// Search evaluates criteria over the selected mailbox. Flags, dates, sizes,
// sequence/UID sets and the common headers use the cached columns; other
// headers read the message header from the blob; TEXT and BODY use the
// full-text index (word-prefix matching, like the web search). For sealed
// messages the subject comes from the session's keyring, other headers from
// the decrypted message, and TEXT/BODY are matched in the session
// (store.SealedSearch, body terms within its budget).
func (s *session) Search(kind imapserver.NumKind, criteria *imap.SearchCriteria, options *imap.SearchOptions) (*imap.SearchData, error) {
	v := s.sel
	ctx, cancel := s.ctx()
	defer cancel()
	if !usesMeta(criteria) {
		ctx = store.WithoutMeta(ctx) // no need to decrypt sealed subjects
	}
	ev := &evaluator{s: s, ctx: ctx, v: v, fts: map[string][]uint32{}}

	data := &imap.SearchData{}
	var seqs imap.SeqSet
	var uids imap.UIDSet
	// CONDSTORE (RFC 7162 section 3.1.5): a search by MODSEQ also returns the
	// highest MODSEQ of the messages it reports.
	byModSeq := usesModSeq(criteria)
	var minModSeq, maxModSeq, allModSeq uint64
	// Messages are loaded in batches, so a search over a large mailbox does
	// not hold every row at once.
	var msgs map[uint32]*store.Message
	for i, uid := range v.uids {
		if i%loadBatch == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			idx := make([]int, 0, loadBatch)
			for j := i; j < min(i+loadBatch, len(v.uids)); j++ {
				idx = append(idx, j)
			}
			var err error
			if msgs, err = v.load(ctx, idx); err != nil {
				return nil, err
			}
		} else if i%64 == 0 {
			if err := ctx.Err(); err != nil { // reading headers can be slow
				return nil, err
			}
		}
		m := msgs[uid]
		if m == nil {
			continue
		}
		ok, err := ev.match(uint32(i+1), m, criteria)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		uids.AddNum(imap.UID(uid))
		num := uid
		if kind == imapserver.NumKindSeq {
			num = uint32(i + 1)
			seqs.AddNum(num)
		}
		if data.Min == 0 || num < data.Min {
			data.Min, minModSeq = num, m.ModSeq
		}
		if num > data.Max {
			data.Max, maxModSeq = num, m.ModSeq
		}
		allModSeq = max(allModSeq, m.ModSeq)
		data.Count++
	}
	if byModSeq && data.Count > 0 {
		switch {
		case options == nil || options.ReturnAll || options.ReturnCount || (!options.ReturnMin && !options.ReturnMax):
			data.ModSeq = allModSeq
		case options.ReturnMin && options.ReturnMax:
			data.ModSeq = max(minModSeq, maxModSeq)
		case options.ReturnMin:
			data.ModSeq = minModSeq
		default:
			data.ModSeq = maxModSeq
		}
	}
	if kind == imapserver.NumKindSeq {
		data.All = seqs
	} else {
		data.All = uids
	}
	if options != nil && options.ReturnSave {
		v.searchRes = uids
	}
	return data, nil
}

// maxSearchTexts caps the distinct TEXT/BODY keys of one SEARCH: each costs
// a full-text query and keeps its matching UIDs for the whole search.
const maxSearchTexts = 16

type evaluator struct {
	s   *session
	ctx context.Context
	v   *selected
	fts map[string][]uint32 // "<scope>\x00<text>" -> matching UIDs, sorted
	ss  *store.SealedSearch // TEXT/BODY over sealed messages; created on first use
	// header of the message being evaluated; messages are evaluated one
	// after another, so one entry is the whole cache
	hdrUID uint32
	hdr    textproto.Header
	hdrOK  bool
}

// usesMeta reports whether c looks at the subject or text of a message
// (which, for a sealed message, means decrypting its subject and preview).
func usesMeta(c *imap.SearchCriteria) bool {
	if len(c.Text) > 0 || len(c.Body) > 0 {
		return true
	}
	for _, h := range c.Header {
		if strings.EqualFold(h.Key, "subject") {
			return true
		}
	}
	for i := range c.Not {
		if usesMeta(&c.Not[i]) {
			return true
		}
	}
	for i := range c.Or {
		if usesMeta(&c.Or[i][0]) || usesMeta(&c.Or[i][1]) {
			return true
		}
	}
	return false
}

// usesModSeq reports whether a MODSEQ criterion occurs anywhere in c.
func usesModSeq(c *imap.SearchCriteria) bool {
	if c.ModSeq != nil {
		return true
	}
	for i := range c.Not {
		if usesModSeq(&c.Not[i]) {
			return true
		}
	}
	for i := range c.Or {
		if usesModSeq(&c.Or[i][0]) || usesModSeq(&c.Or[i][1]) {
			return true
		}
	}
	return false
}

func (e *evaluator) match(seq uint32, m *store.Message, c *imap.SearchCriteria) (bool, error) {
	// MODSEQ <n>: changed at or after n. Flags and keywords share one MODSEQ
	// per message, so the optional entry name and type make no difference.
	if c.ModSeq != nil && m.ModSeq < c.ModSeq.ModSeq {
		return false, nil
	}
	for _, set := range c.SeqNum {
		if !e.inSet(set, seq, m.UID) {
			return false, nil
		}
	}
	for _, set := range c.UID {
		if !e.inSet(set, seq, m.UID) {
			return false, nil
		}
	}
	if !dateMatch(m.InternalDate, c.Since, c.Before) {
		return false, nil
	}
	if !c.SentSince.IsZero() || !c.SentBefore.IsZero() {
		sent := m.SentAt
		if sent.IsZero() {
			sent = m.InternalDate
		}
		if !dateMatch(sent, c.SentSince, c.SentBefore) {
			return false, nil
		}
	}
	for _, f := range c.Flag {
		if !hasFlag(m, f) {
			return false, nil
		}
	}
	for _, f := range c.NotFlag {
		if hasFlag(m, f) {
			return false, nil
		}
	}
	if c.Larger > 0 && m.Size <= c.Larger {
		return false, nil
	}
	if c.Smaller > 0 && m.Size >= c.Smaller {
		return false, nil
	}
	for _, h := range c.Header {
		ok, err := e.header(m, h.Key, h.Value)
		if err != nil || !ok {
			return false, err
		}
	}
	for _, t := range c.Body {
		ok, err := e.text(m, "{body attachments}", t)
		if err != nil || !ok {
			return false, err
		}
	}
	for _, t := range c.Text {
		ok, err := e.text(m, "", t)
		if err != nil || !ok {
			return false, err
		}
	}
	for i := range c.Not {
		ok, err := e.match(seq, m, &c.Not[i])
		if err != nil || ok {
			return false, err
		}
	}
	for i := range c.Or {
		a, err := e.match(seq, m, &c.Or[i][0])
		if err != nil {
			return false, err
		}
		if !a {
			b, err := e.match(seq, m, &c.Or[i][1])
			if err != nil || !b {
				return false, err
			}
		}
	}
	return true, nil
}

func (e *evaluator) inSet(set imap.NumSet, seq, uid uint32) bool {
	if imap.IsSearchRes(set) {
		return e.v.searchRes.Contains(imap.UID(uid))
	}
	switch set := set.(type) {
	case imap.SeqSet:
		n := uint32(len(e.v.uids))
		for _, r := range set {
			if inRange(seq, r.Start, r.Stop, n) {
				return true
			}
		}
	case imap.UIDSet:
		last := e.v.lastUID()
		for _, r := range set {
			if inRange(uid, uint32(r.Start), uint32(r.Stop), last) {
				return true
			}
		}
	}
	return false
}

// inRange evaluates "start:stop" where 0 stands for "*" (= max).
func inRange(x, start, stop, max uint32) bool {
	if start == 0 {
		start = max
	}
	if stop == 0 {
		stop = max
	}
	if start > stop {
		start, stop = stop, start
	}
	return x >= start && x <= stop
}

// dateMatch compares calendar dates only, as RFC 3501 requires.
func dateMatch(t, since, before time.Time) bool {
	day := func(t time.Time) time.Time { return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC) }
	d := day(t)
	if !since.IsZero() && d.Before(day(since)) {
		return false
	}
	if !before.IsZero() && !d.Before(day(before)) {
		return false
	}
	return true
}

func hasFlag(m *store.Message, f imap.Flag) bool {
	for _, sf := range systemFlags {
		if strings.EqualFold(string(f), string(sf.flag)) {
			return m.Flags.Has(sf.bit)
		}
	}
	if strings.HasPrefix(string(f), `\`) {
		return false // \Recent is never set
	}
	for _, k := range m.Keywords {
		if strings.EqualFold(k, string(f)) {
			return true
		}
	}
	return false
}

var wordDecoder = &mime.WordDecoder{CharsetReader: gomessage.CharsetReader}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

func addrMatch(l []mailmsg.Address, value string) bool {
	for _, a := range l {
		if containsFold(a.Name, value) || containsFold(a.Email, value) || containsFold(a.Name+" <"+a.Email+">", value) {
			return true
		}
	}
	return false
}

// header implements HEADER/FROM/TO/CC/BCC/SUBJECT: substring match,
// case-insensitive; an empty value matches any message with the field.
func (e *evaluator) header(m *store.Message, key, value string) (bool, error) {
	env := m.Envelope()
	switch strings.ToLower(key) {
	case "subject":
		if value != "" {
			return containsFold(m.Subject, value), nil
		}
	case "from":
		if value != "" {
			return addrMatch(env.From, value), nil
		}
	case "to":
		if value != "" {
			return addrMatch(env.To, value), nil
		}
	case "cc":
		if value != "" {
			return addrMatch(env.Cc, value), nil
		}
	case "bcc":
		if value != "" {
			return addrMatch(env.Bcc, value), nil
		}
	case "message-id":
		if value != "" {
			return containsFold("<"+m.MessageID+">", value), nil
		}
	}
	if !e.hdrOK || e.hdrUID != m.UID {
		if m.Sealed {
			// Decrypting the whole message for a header: the same budget as
			// body terms (store.SealedSearch), so one SEARCH cannot decrypt
			// the whole mailbox.
			if e.ss == nil {
				e.ss = e.s.a.Store.NewSealedSearch(e.ctx)
			}
			if !e.ss.Spend(m) {
				return false, nil
			}
		}
		f, err := e.s.a.Store.OpenMessage(e.ctx, m)
		if err != nil {
			return false, nil
		}
		e.hdr, _ = textproto.ReadHeader(bufio.NewReader(f))
		f.Close()
		e.hdrUID, e.hdrOK = m.UID, true
	}
	h := e.hdr
	fields := h.FieldsByKey(key)
	for fields.Next() {
		if value == "" {
			return true, nil
		}
		v, err := wordDecoder.DecodeHeader(fields.Value())
		if err != nil {
			v = fields.Value()
		}
		if containsFold(v, value) {
			return true, nil
		}
	}
	return false, nil
}

// text matches TEXT (scope "") and BODY (scope "{body attachments}") through
// the full-text index; results are computed once per search term.
func (e *evaluator) text(m *store.Message, scope, value string) (bool, error) {
	key := scope + "\x00" + value
	set, ok := e.fts[key]
	if !ok {
		if len(e.fts) >= maxSearchTexts {
			return false, imapErr(imap.StatusResponseTypeBad, imap.ResponseCodeLimit, "Too many TEXT and BODY search keys")
		}
		var err error
		if set, err = e.ftsUIDs(scope, value); err != nil {
			return false, err
		}
		e.fts[key] = set
	}
	if set == nil { // nothing searchable in the term: match everything, like an empty string
		return true, nil
	}
	if m.Sealed {
		// The index only has sender and recipients of a sealed message.
		if e.ss == nil {
			e.ss = e.s.a.Store.NewSealedSearch(e.ctx)
		}
		fields := store.SearchAll
		if scope != "" {
			fields = store.SearchBody | store.SearchAttachments
		}
		return e.ss.Match(m, value, fields), nil
	}
	_, found := slices.BinarySearch(set, m.UID)
	return found, nil
}

func (e *evaluator) ftsUIDs(scope, value string) ([]uint32, error) {
	var terms []string
	for _, t := range strings.Fields(value) {
		if !strings.ContainsFunc(t, isWordRune) {
			continue
		}
		terms = append(terms, `"`+strings.ReplaceAll(t, `"`, `""`)+`"*`)
	}
	if len(terms) == 0 {
		return nil, nil
	}
	expr := strings.Join(terms, " ")
	if scope != "" {
		expr = scope + " : (" + expr + ")"
	}
	rows, err := e.s.a.Store.Reader().QueryContext(e.ctx, `SELECT m.uid FROM message_fts
		JOIN messages m ON m.blob_id = message_fts.rowid
		WHERE message_fts MATCH ? AND m.mailbox_id = ?`, expr, e.v.mb.ID)
	if err != nil {
		e.s.a.Log.Warn("imap: full-text search", "err", err)
		return []uint32{}, nil
	}
	defer rows.Close()
	set := []uint32{} // not nil: nil matches everything
	for rows.Next() {
		var uid uint32
		if err := rows.Scan(&uid); err != nil {
			return nil, err
		}
		set = append(set, uid)
	}
	slices.Sort(set)
	return set, rows.Err()
}

func isWordRune(r rune) bool {
	return r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r > 0x7f
}
