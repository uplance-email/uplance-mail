package imapserver

// CONDSTORE and QRESYNC (RFC 7162). This file is not part of upstream
// go-imap; see ../README.md.

import (
	"fmt"
	"strings"

	"github.com/emersion/go-imap/v2"

	"uplancemail/internal/third_party/goimap/internal/imapwire"
)

// SessionCondStore is an IMAP session which supports CONDSTORE (RFC 7162).
//
// Such a session:
//
//   - fills SelectData.HighestModSeq and, when asked for it,
//     StatusData.HighestModSeq;
//   - honours FetchOptions.ModSeq and FetchOptions.ChangedSince in Fetch
//     (FetchResponseWriter.WriteModSeq);
//   - honours FetchWriter.UnchangedSince in Store and reports the messages
//     which failed the test with FetchWriter.SetModified;
//   - honours SearchCriteria.ModSeq and fills SearchData.ModSeq;
//   - includes the mod-sequence in every FETCH response which reports flags
//     once Conn.EnabledCaps has CONDSTORE (UpdateWriter.WriteMessageFlagsModSeq).
type SessionCondStore interface {
	Session

	// HighestModSeq returns the highest mod-sequence of the selected mailbox
	// for which every change has been reported to the client. It is only
	// called in the selected state.
	HighestModSeq() uint64
}

// QResyncOptions is the QRESYNC parameter of SELECT and EXAMINE.
type QResyncOptions struct {
	UIDValidity uint32
	ModSeq      uint64
	KnownUIDs   imap.UIDSet // nil if omitted (all messages)
	// Optional message sequence match data: SeqMatchSeqs[i] was the sequence
	// number of the message with UID SeqMatchUIDs[i]. Both are nil if omitted.
	SeqMatchSeqs imap.SeqSet
	SeqMatchUIDs imap.UIDSet
}

// SessionQResync is an IMAP session which supports QRESYNC (RFC 7162).
//
// Once Conn.EnabledCaps has QRESYNC, such a session reports expunged messages
// with WriteVanished instead of WriteExpunge.
type SessionQResync interface {
	SessionCondStore

	// SelectQResync is called right after a successful Select for a SELECT or
	// EXAMINE command with a QRESYNC parameter. The session writes a VANISHED
	// (EARLIER) response and the FETCH responses for the messages changed
	// since the client's cached state. If options.UIDValidity doesn't match
	// the mailbox, it does nothing.
	SelectQResync(w *FetchWriter, options *QResyncOptions) error
	// FetchVanished is called before Fetch for a UID FETCH command with the
	// VANISHED modifier. The session writes a VANISHED (EARLIER) response
	// for the UIDs in uids expunged since changedSince.
	FetchVanished(w *FetchWriter, uids imap.UIDSet, changedSince uint64) error
}

func (c *Conn) condStoreSession() SessionCondStore {
	if !c.server.options.caps().Has(imap.CapCondStore) {
		return nil
	}
	sess, _ := c.session.(SessionCondStore)
	return sess
}

func (c *Conn) qresyncSession() SessionQResync {
	if !c.server.options.caps().Has(imap.CapQResync) {
		return nil
	}
	sess, _ := c.session.(SessionQResync)
	return sess
}

func (c *Conn) isEnabled(cap imap.Cap) bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.enabled.Has(cap)
}

// enableCondStore is called for every "CONDSTORE enabling command" (RFC 7162
// section 3.1). The first one sent while a mailbox is selected is answered
// with the mailbox's HIGHESTMODSEQ.
func (c *Conn) enableCondStore() error {
	sess := c.condStoreSession()
	if sess == nil {
		return newClientBugError("CONDSTORE is not supported")
	}

	c.mutex.Lock()
	already := c.enabled.Has(imap.CapCondStore)
	c.enabled[imap.CapCondStore] = struct{}{}
	c.mutex.Unlock()

	if already || c.state != imap.ConnStateSelected {
		return nil
	}
	return c.writeHighestModSeq(sess.HighestModSeq())
}

func (c *Conn) writeHighestModSeq(modSeq uint64) error {
	enc := newResponseEncoder(c)
	defer enc.end()
	enc.Atom("*").SP().Atom("OK").SP()
	enc.Special('[').Atom("HIGHESTMODSEQ").SP().ModSeq(modSeq).Special(']')
	enc.SP().Text("Highest")
	return enc.CRLF()
}

func (c *Conn) writeVanished(earlier bool, uids imap.UIDSet) error {
	if len(uids) == 0 {
		return nil
	}
	if uids.Dynamic() {
		return fmt.Errorf("imapserver: VANISHED response with a dynamic UID set")
	}
	enc := newResponseEncoder(c)
	defer enc.end()
	enc.Atom("*").SP().Atom("VANISHED").SP()
	if earlier {
		enc.Special('(').Atom("EARLIER").Special(')').SP()
	}
	return enc.NumSet(uids).CRLF()
}

// selectParams are the parameters of SELECT and EXAMINE (RFC 4466 section
// 2.4.1).
type selectParams struct {
	condStore bool
	qresync   *QResyncOptions
}

func readSelectParams(dec *imapwire.Decoder, params *selectParams) error {
	return dec.ExpectList(func() error {
		var name string
		if !dec.ExpectAtom(&name) {
			return dec.Err()
		}
		switch strings.ToUpper(name) {
		case "CONDSTORE":
			params.condStore = true
		case "QRESYNC":
			if params.qresync != nil {
				return newClientBugError("Duplicate QRESYNC parameter")
			}
			params.qresync = new(QResyncOptions)
			return readQResyncParam(dec, params.qresync)
		default:
			return newClientBugError("Unknown SELECT parameter")
		}
		return nil
	})
}

func readQResyncParam(dec *imapwire.Decoder, options *QResyncOptions) error {
	if !dec.ExpectSP() || !dec.ExpectSpecial('(') || !dec.ExpectNumber(&options.UIDValidity) || !dec.ExpectSP() || !dec.ExpectModSeq(&options.ModSeq) {
		return dec.Err()
	}
	if dec.SP() {
		hasSeqMatch := dec.Special('(')
		if !hasSeqMatch {
			if !dec.ExpectUIDSet(&options.KnownUIDs) {
				return dec.Err()
			}
			if dec.SP() {
				if !dec.ExpectSpecial('(') {
					return dec.Err()
				}
				hasSeqMatch = true
			}
		}
		if hasSeqMatch {
			var seqs imap.NumSet
			if !dec.ExpectNumSet(imapwire.NumKindSeq, &seqs) || !dec.ExpectSP() || !dec.ExpectUIDSet(&options.SeqMatchUIDs) || !dec.ExpectSpecial(')') {
				return dec.Err()
			}
			var ok bool
			if options.SeqMatchSeqs, ok = seqs.(imap.SeqSet); !ok {
				return newClientBugError("Invalid QRESYNC sequence match data")
			}
		}
	}
	if !dec.ExpectSpecial(')') {
		return dec.Err()
	}
	if options.KnownUIDs.Dynamic() || options.SeqMatchSeqs.Dynamic() || options.SeqMatchUIDs.Dynamic() {
		return newClientBugError("QRESYNC sets must not contain \"*\" or \"$\"")
	}
	return nil
}

// readFetchModifiers reads the FETCH modifiers which follow the data items.
func readFetchModifiers(dec *imapwire.Decoder, options *imap.FetchOptions) (changedSince, vanished bool, err error) {
	err = dec.ExpectList(func() error {
		var name string
		if !dec.ExpectAtom(&name) {
			return dec.Err()
		}
		switch strings.ToUpper(name) {
		case "CHANGEDSINCE":
			if changedSince {
				return newClientBugError("Duplicate CHANGEDSINCE modifier")
			}
			changedSince = true
			if !dec.ExpectSP() || !dec.ExpectModSeq(&options.ChangedSince) {
				return dec.Err()
			}
		case "VANISHED":
			vanished = true
		default:
			return newClientBugError("Unknown FETCH modifier")
		}
		return nil
	})
	return changedSince, vanished, err
}

// readStoreModifiers reads the STORE modifiers which precede the data item.
func readStoreModifiers(dec *imapwire.Decoder) (unchangedSince *uint64, isList bool, err error) {
	isList, err = dec.List(func() error {
		var name string
		if !dec.ExpectAtom(&name) {
			return dec.Err()
		}
		if !strings.EqualFold(name, "UNCHANGEDSINCE") {
			return newClientBugError("Unknown STORE modifier")
		}
		if unchangedSince != nil {
			return newClientBugError("Duplicate UNCHANGEDSINCE modifier")
		}
		unchangedSince = new(uint64)
		if !dec.ExpectSP() || !dec.ExpectModSeq(unchangedSince) {
			return dec.Err()
		}
		return nil
	})
	return unchangedSince, isList, err
}

// readSearchModSeq reads the arguments of the MODSEQ search key.
func readSearchModSeq(dec *imapwire.Decoder) (*imap.SearchCriteriaModSeq, error) {
	var modSeq imap.SearchCriteriaModSeq
	if !dec.ExpectSP() {
		return nil, dec.Err()
	}
	if !dec.ModSeq(&modSeq.ModSeq) {
		var name, typ string
		if !dec.ExpectString(&name) || !dec.ExpectSP() || !dec.ExpectAtom(&typ) || !dec.ExpectSP() || !dec.ExpectModSeq(&modSeq.ModSeq) {
			return nil, dec.Err()
		}
		switch typ := imap.SearchCriteriaMetadataType(strings.ToLower(typ)); typ {
		case imap.SearchCriteriaMetadataAll, imap.SearchCriteriaMetadataPrivate, imap.SearchCriteriaMetadataShared:
			modSeq.MetadataType = typ
		default:
			return nil, newClientBugError("Unknown MODSEQ entry type")
		}
		modSeq.MetadataName = name
	}
	return &modSeq, nil
}

func searchUsesModSeq(criteria *imap.SearchCriteria) bool {
	if criteria.ModSeq != nil {
		return true
	}
	for i := range criteria.Not {
		if searchUsesModSeq(&criteria.Not[i]) {
			return true
		}
	}
	for i := range criteria.Or {
		if searchUsesModSeq(&criteria.Or[i][0]) || searchUsesModSeq(&criteria.Or[i][1]) {
			return true
		}
	}
	return false
}

// UnchangedSince returns the UNCHANGEDSINCE modifier of the STORE command
// being handled. ok is false if the command has none. Unlike
// StoreOptions.UnchangedSince, this tells "UNCHANGEDSINCE 0" (which no
// message passes) from an unconditional STORE.
func (w *FetchWriter) UnchangedSince() (modSeq uint64, ok bool) {
	if w.unchangedSince == nil {
		return 0, false
	}
	return *w.unchangedSince, true
}

// SetModified sets the messages which failed the UNCHANGEDSINCE test of the
// STORE command being handled; they are returned in the MODIFIED response
// code. numSet must be of the same kind as the command's message set.
func (w *FetchWriter) SetModified(numSet imap.NumSet) {
	w.modified = numSet
}

// WriteVanishedEarlier writes a VANISHED (EARLIER) response (RFC 7162 section
// 3.2.10). It does nothing if uids is empty.
func (w *FetchWriter) WriteVanishedEarlier(uids imap.UIDSet) error {
	return w.conn.writeVanished(true, uids)
}

// WriteModSeq writes the message's mod-sequence.
func (w *FetchResponseWriter) WriteModSeq(modSeq uint64) {
	w.writeItemSep()
	w.enc.Atom("MODSEQ").SP().Special('(').ModSeq(modSeq).Special(')')
}

// WriteVanished writes a VANISHED response: the QRESYNC replacement of
// EXPUNGE responses. It does nothing if uids is empty.
func (w *UpdateWriter) WriteVanished(uids imap.UIDSet) error {
	if !w.allowExpunge {
		return fmt.Errorf("imapserver: VANISHED updates are not allowed in this context")
	}
	return w.conn.writeVanished(false, uids)
}

// WriteMessageFlagsModSeq writes a FETCH response with FLAGS and MODSEQ.
func (w *UpdateWriter) WriteMessageFlagsModSeq(seqNum uint32, uid imap.UID, flags []imap.Flag, modSeq uint64) error {
	fetchWriter := &FetchWriter{conn: w.conn}
	respWriter := fetchWriter.CreateMessage(seqNum)
	if uid != 0 {
		respWriter.WriteUID(uid)
	}
	respWriter.WriteFlags(flags)
	respWriter.WriteModSeq(modSeq)
	return respWriter.Close()
}

// WriteVanished notifies the client that the messages with the provided UIDs
// have been deleted: the QRESYNC replacement of EXPUNGE responses.
func (w *ExpungeWriter) WriteVanished(uids imap.UIDSet) error {
	if w.conn == nil || len(uids) == 0 {
		return nil
	}
	w.conn.expunged = true
	return w.conn.writeVanished(false, uids)
}

// WriteVanished writes a VANISHED response for a MOVE command: the QRESYNC
// replacement of EXPUNGE responses.
func (w *MoveWriter) WriteVanished(uids imap.UIDSet) error {
	if len(uids) == 0 {
		return nil
	}
	w.conn.expunged = true
	return w.conn.writeVanished(false, uids)
}
