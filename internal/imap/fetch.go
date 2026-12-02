package imap

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/emersion/go-imap/v2"
	"golang.org/x/net/idna"

	"uplancemail/internal/crypt"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
	"uplancemail/internal/third_party/goimap/imapserver"
)

func (s *session) Fetch(w *imapserver.FetchWriter, numSet imap.NumSet, options *imap.FetchOptions) error {
	v := s.sel
	ctx, cancel := s.ctx()
	defer cancel()
	if len(options.BodySection)+len(options.BinarySection)+len(options.BinarySectionSize) > maxFetchSections {
		return imapErr(imap.StatusResponseTypeBad, "", fmt.Sprintf("At most %d body sections per FETCH", maxFetchSections))
	}
	idx := v.resolve(numSet)
	if len(idx) == 0 {
		return nil
	}
	if !options.Envelope {
		// Only ENVELOPE shows the subject: skip decrypting sealed ones.
		ctx = store.WithoutMeta(ctx)
	}
	if options.ChangedSince > 0 {
		// CONDSTORE (RFC 7162 section 3.1.4.1): only the messages of the set
		// changed since that MODSEQ. The store finds those by index, so a
		// client polling "UID FETCH 1:* (FLAGS) (CHANGEDSINCE n)" does not
		// read the whole mailbox.
		return v.eachChanged(ctx, options.ChangedSince, func(changed []*store.Message) error {
			msgs := make(map[uint32]*store.Message, len(changed))
			var sel []int
			for _, m := range changed {
				i, ok := v.index(m.UID)
				if !ok {
					continue
				}
				if j := sort.SearchInts(idx, i); j < len(idx) && idx[j] == i {
					msgs[m.UID] = m
					sel = append(sel, i)
				}
			}
			return s.fetchBatch(ctx, w, sel, msgs, options)
		})
	}
	// In batches, so a FETCH 1:* never holds every message row at once.
	for start := 0; start < len(idx); start += loadBatch {
		batch := idx[start:min(start+loadBatch, len(idx))]
		msgs, err := v.load(ctx, batch)
		if err != nil {
			return err
		}
		if err := s.fetchBatch(ctx, w, batch, msgs, options); err != nil {
			return err
		}
	}
	return nil
}

// fetchBatch answers FETCH for the view indexes idx, whose messages are msgs.
func (s *session) fetchBatch(ctx context.Context, w *imapserver.FetchWriter, idx []int, msgs map[uint32]*store.Message, options *imap.FetchOptions) error {
	v := s.sel
	if len(idx) == 0 {
		return nil
	}

	// Reading a body section without .PEEK sets \Seen (RFC 3501 6.4.5); the
	// new flags are then part of the response.
	seenSet := map[uint32]bool{}
	if !v.readOnly && setsSeen(options) {
		var unseen []uint32
		for _, m := range msgs {
			if !m.Flags.Has(store.FlagSeen) {
				unseen = append(unseen, m.UID)
			}
		}
		if len(unseen) > 0 {
			res, err := s.a.Store.StoreFlags(ctx, store.StoreFlagsParams{MailboxID: v.mb.ID,
				Sel: store.UIDSel{UIDs: unseen}, Op: store.FlagsAdd, Flags: store.FlagSeen})
			if err != nil {
				return storeErr(err)
			}
			if len(res.Changed) > 0 {
				v.own[res.ModSeq] = true
			}
			for _, c := range res.Changed {
				if m := msgs[c.UID]; m != nil {
					m.Flags, m.Keywords, m.ModSeq = c.Flags, c.Keywords, c.ModSeq
					seenSet[c.UID] = true
				}
			}
		}
	}

	// Once CONDSTORE is enabled, flags are never reported without MODSEQ.
	condStore := s.condStore()
	for _, i := range idx {
		m := msgs[v.uids[i]]
		if m == nil {
			continue // expunged meanwhile; the EXPUNGE follows later
		}
		seen := seenSet[m.UID]
		if err := s.fetchOne(ctx, w, uint32(i+1), m, options, seen, options.ModSeq || (seen && condStore)); err != nil {
			return err
		}
	}
	return nil
}

func setsSeen(o *imap.FetchOptions) bool {
	for _, bs := range o.BodySection {
		if !bs.Peek {
			return true
		}
	}
	for _, bs := range o.BinarySection {
		if !bs.Peek {
			return true
		}
	}
	return false
}

func needsBlob(o *imap.FetchOptions) bool {
	return o.BodyStructure != nil || len(o.BodySection) > 0 || len(o.BinarySection) > 0 || len(o.BinarySectionSize) > 0
}

// maxFetchSections caps the body sections of one FETCH: each is extracted
// into memory (up to a message's size) while it is written.
const maxFetchSections = 64

func (s *session) fetchOne(ctx context.Context, w *imapserver.FetchWriter, seq uint32, m *store.Message, o *imap.FetchOptions, seenChanged, modSeq bool) error {
	var (
		f        *store.RawMessage
		rewind   func() io.Reader
		bs       imap.BodyStructure
		binSizes []uint32
	)
	// Only opening the file can fail; the extractions below cannot, so the
	// sections are produced one at a time while the response is written.
	if needsBlob(o) {
		var err error
		if f, err = s.a.Store.OpenMessage(ctx, m); errors.Is(err, crypt.ErrLocked) {
			// Sealed to a key generation this app password does not open.
			return no(imap.ResponseCodeUnavailable, "Message is encrypted with an older key this login cannot open (from before a password reset): unlock older mail in the web app, then create a new app password")
		} else if err != nil {
			s.a.Log.Error("imap: open message", "user", s.user.ID, "mailbox", m.MailboxID, "uid", m.UID, "err", err)
			return no(imap.ResponseCodeServerBug, "Message content unavailable")
		}
		defer f.Close()
		rewind = func() io.Reader {
			_, _ = f.Seek(0, io.SeekStart)
			return bufio.NewReaderSize(f, 32<<10)
		}
		if o.BodyStructure != nil {
			bs = imapserver.ExtractBodyStructure(rewind())
		}
		for _, item := range o.BinarySectionSize {
			binSizes = append(binSizes, imapserver.ExtractBinarySectionSize(rewind(), item))
		}
	}

	mw := w.CreateMessage(seq)
	mw.WriteUID(imap.UID(m.UID))
	if o.Flags || seenChanged {
		mw.WriteFlags(flagsOf(m.Flags, m.Keywords))
	}
	if modSeq {
		mw.WriteModSeq(m.ModSeq)
	}
	if o.InternalDate {
		mw.WriteInternalDate(m.InternalDate)
	}
	if o.RFC822Size {
		mw.WriteRFC822Size(m.Size)
	}
	if o.Envelope {
		mw.WriteEnvelope(envelopeOf(m, s.utf8Accept()))
	}
	if o.BodyStructure != nil {
		mw.WriteBodyStructure(bs)
	}
	for _, item := range o.BodySection {
		if wholeMessage(item) {
			off, n := partialRange(m.Size, item.Partial)
			if err := writeLiteral(mw.WriteBodySection(item, n), io.NewSectionReader(f, off, n)); err != nil {
				return err
			}
			continue
		}
		data := imapserver.ExtractBodySection(rewind(), item)
		if err := writeLiteral(mw.WriteBodySection(item, int64(len(data))), bytes.NewReader(data)); err != nil {
			return err
		}
	}
	for _, item := range o.BinarySection {
		data := imapserver.ExtractBinarySection(rewind(), item)
		if err := writeLiteral(mw.WriteBinarySection(item, int64(len(data))), bytes.NewReader(data)); err != nil {
			return err
		}
	}
	for i, item := range o.BinarySectionSize {
		mw.WriteBinarySectionSize(item, binSizes[i])
	}
	return mw.Close()
}

// writeLiteral copies the announced literal and closes it (which fails if
// fewer bytes than announced were written).
func writeLiteral(wc io.WriteCloser, r io.Reader) error {
	_, err := io.Copy(wc, r)
	if cerr := wc.Close(); err == nil {
		err = cerr
	}
	return err
}

// wholeMessage reports whether a section is BODY[] / RFC822 (optionally
// partial), which is served straight from the blob file.
func wholeMessage(item *imap.FetchItemBodySection) bool {
	return len(item.Part) == 0 && item.Specifier == imap.PartSpecifierNone &&
		len(item.HeaderFields) == 0 && len(item.HeaderFieldsNot) == 0
}

func partialRange(size int64, p *imap.SectionPartial) (offset, count int64) {
	if p == nil {
		return 0, size
	}
	if p.Offset >= size {
		return size, 0
	}
	count = size - p.Offset
	if p.Size >= 0 && p.Size < count {
		count = p.Size
	}
	return p.Offset, count
}

// utf8Accept reports whether the client takes raw UTF-8 in strings: it
// sent ENABLE UTF8=ACCEPT (RFC 6855) or ENABLE IMAP4rev2. The server
// library then writes UTF-8 in quoted strings; otherwise it would put such a
// string into a literal, as 8-bit octets the client did not ask for.
func (s *session) utf8Accept() bool {
	if s.conn == nil {
		return false
	}
	caps := s.conn.EnabledCaps()
	return caps.Has(imap.CapUTF8Accept) || caps.Has(imap.CapIMAP4rev2)
}

// envelopeOf builds the ENVELOPE from the columns cached at delivery, so
// message lists never touch the blob files. Subject and display names are
// RFC 2047-encoded by the library for every client; for one without
// UTF-8 (utf8 false) the addresses are downgraded as well (downgradeAddr).
func envelopeOf(m *store.Message, utf8 bool) *imap.Envelope {
	e := m.Envelope()
	env := &imap.Envelope{
		Date:      m.SentAt,
		Subject:   m.Subject,
		From:      addrs(e.From, utf8),
		Sender:    addrs(e.Sender, utf8),
		ReplyTo:   addrs(e.ReplyTo, utf8),
		To:        addrs(e.To, utf8),
		Cc:        addrs(e.Cc, utf8),
		Bcc:       addrs(e.Bcc, utf8),
		MessageID: m.MessageID,
	}
	if m.InReplyTo != "" {
		env.InReplyTo = []string{m.InReplyTo}
	}
	return env
}

func addrs(l []mailmsg.Address, utf8 bool) []imap.Address {
	if len(l) == 0 {
		return nil
	}
	out := make([]imap.Address, 0, len(l))
	for _, a := range l {
		mailbox, host := a.Email, ""
		if i := strings.LastIndexByte(a.Email, '@'); i >= 0 {
			mailbox, host = a.Email[:i], a.Email[i+1:]
		}
		addr := imap.Address{Name: a.Name, Mailbox: mailbox, Host: host}
		if !utf8 {
			addr = downgradeAddr(addr)
		}
		out = append(out, addr)
	}
	return out
}

// Where an internationalized address goes for a client without UTF-8
// (RFC 6858 2.1: an invalid address whose display name says what happened).
const (
	eaiMailbox = "invalid"
	eaiHost    = "internationalized-address.invalid"
)

// downgradeAddr makes an ENVELOPE address ASCII for a client that did not
// enable UTF8=ACCEPT (RFC 6855 7): an IDN domain becomes its A-labels; an
// address that has no ASCII form (UTF-8 local part) becomes
// invalid@internationalized-address.invalid with the original in the
// display name, which the library sends RFC 2047-encoded. Replying to it
// fails visibly instead of going to a mangled address.
func downgradeAddr(a imap.Address) imap.Address {
	if isASCII(a.Mailbox) && isASCII(a.Host) {
		return a
	}
	if isASCII(a.Mailbox) && a.Host != "" {
		if h, err := idna.Lookup.ToASCII(a.Host); err == nil && isASCII(h) {
			a.Host = h
			return a
		}
	}
	orig := a.Mailbox
	if a.Host != "" {
		orig += "@" + a.Host
	}
	name := orig
	if a.Name != "" {
		name = a.Name + " (" + orig + ")"
	}
	return imap.Address{Name: name, Mailbox: eaiMailbox, Host: eaiHost}
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
