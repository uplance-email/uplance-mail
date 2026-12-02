package imap

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"

	"uplancemail/internal/events"
	"uplancemail/internal/store"
	"uplancemail/internal/third_party/goimap/imapserver"
)

// selected is a session's view of its selected mailbox.
type selected struct {
	s        *session
	mb       *store.Mailbox
	sub      *events.Subscription
	readOnly bool

	// uids is the mailbox as the client knows it: sequence number = index+1.
	// It may still contain messages expunged elsewhere while an EXPUNGE
	// response cannot be sent yet (during FETCH, STORE and SEARCH).
	uids   []uint32
	modseq uint64 // mailbox HIGHESTMODSEQ the view is synced to
	dirty  bool   // a relevant event arrived since the last sync
	stale  bool   // the view holds expunged messages not yet reported
	// reported is the HIGHESTMODSEQ the client may cache (CONDSTORE): modseq,
	// except while expunges up to it are still unreported (stale). A client
	// resynchronising from a later value would never learn of those.
	reported uint64

	own       map[uint64]bool // MODSEQs of this session's own flag changes (already reported)
	searchRes imap.UIDSet     // SEARCHRES ($)
}

func (v *selected) close() { v.sub.Close() }

func (v *selected) index(uid uint32) (int, bool) {
	i := sort.Search(len(v.uids), func(i int) bool { return v.uids[i] >= uid })
	return i, i < len(v.uids) && v.uids[i] == uid
}

func (v *selected) lastUID() uint32 {
	if len(v.uids) == 0 {
		return 0
	}
	return v.uids[len(v.uids)-1]
}

// drain consumes pending bus events and reports whether a sync is due.
func (v *selected) drain() bool {
	for {
		select {
		case ev, ok := <-v.sub.C:
			if !ok {
				return true
			}
			if relevant(ev, v.mb.ID) {
				v.dirty = true
			}
			continue
		default:
		}
		break
	}
	if v.sub.Overflowed() {
		v.dirty = true
	}
	return v.dirty
}

func (v *selected) poll(w *imapserver.UpdateWriter, allowExpunge bool) error {
	if !v.drain() && !(allowExpunge && v.stale) {
		return nil
	}
	return v.sync(w, allowExpunge)
}

// sync diffs the store against the view and reports the differences:
// EXPUNGE (only if allowed), EXISTS and FETCH FLAGS.
func (v *selected) sync(w *imapserver.UpdateWriter, allowExpunge bool) error {
	ctx, cancel := v.s.ctx()
	defer cancel()
	mb, err := v.s.a.Store.MailboxByID(ctx, v.s.user.ID, v.mb.ID)
	if errors.Is(err, store.ErrNotFound) {
		v.s.conn.Bye("Selected mailbox was deleted")
		return errSelectedGone
	} else if err != nil {
		return err
	}
	v.dirty = false
	v.mb = mb
	if mb.HighestModSeq == v.modseq && !(allowExpunge && v.stale) {
		return nil
	}
	condStore := v.s.condStore()
	cur, err := v.s.a.Store.ListUIDs(ctx, mb.ID)
	if err != nil {
		return err
	}

	// Expunged: in the view but no longer in the store.
	present := func(uid uint32) bool {
		i := sort.Search(len(cur), func(i int) bool { return cur[i] >= uid })
		return i < len(cur) && cur[i] == uid
	}
	if allowExpunge {
		var gone []uint32
		for _, uid := range v.uids {
			if !present(uid) {
				gone = append(gone, uid)
			}
		}
		if err := v.expunged(w, gone); err != nil {
			return err
		}
		v.stale = false
	} else {
		for _, uid := range v.uids {
			if !present(uid) {
				v.stale = true
				break
			}
		}
	}

	// New messages: UIDs only grow, so they all follow the view's last UID.
	last := v.lastUID()
	if i := sort.Search(len(cur), func(i int) bool { return cur[i] > last }); i < len(cur) {
		v.uids = append(v.uids, cur[i:]...)
		if err := w.WriteNumMessages(uint32(len(v.uids))); err != nil {
			return err
		}
	}

	// Flag changes made elsewhere.
	if mb.HighestModSeq > v.modseq {
		err := v.eachChanged(ctx, v.modseq, func(changed []*store.Message) error {
			for _, m := range changed {
				if m.UID > last || v.own[m.ModSeq] {
					continue // new to the client (it fetches them) or already reported
				}
				i, ok := v.index(m.UID)
				if !ok {
					continue
				}
				var err error
				if condStore {
					err = w.WriteMessageFlagsModSeq(uint32(i+1), imap.UID(m.UID), flagsOf(m.Flags, m.Keywords), m.ModSeq)
				} else {
					err = w.WriteMessageFlags(uint32(i+1), imap.UID(m.UID), flagsOf(m.Flags, m.Keywords))
				}
				if err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	v.modseq = max(v.modseq, mb.HighestModSeq)
	if !v.stale {
		v.reported = v.modseq
	}
	for ms := range v.own {
		if ms <= v.modseq {
			delete(v.own, ms)
		}
	}
	return nil
}

type expungeWriter interface {
	WriteExpunge(seqNum uint32) error
	WriteVanished(uids imap.UIDSet) error
}

// expunged removes UIDs from the view and reports them: as one VANISHED
// response once QRESYNC is enabled, otherwise as an EXPUNGE each. Highest
// sequence numbers go first, so no reported number shifts the next one.
// UIDs which are not in the view are not reported.
func (v *selected) expunged(w expungeWriter, uids []uint32) error {
	if len(uids) == 0 {
		return nil
	}
	drop := make(map[uint32]bool, len(uids))
	for _, u := range uids {
		drop[u] = true
	}
	var seqs []uint32 // descending
	for i := len(v.uids) - 1; i >= 0; i-- {
		if drop[v.uids[i]] {
			seqs = append(seqs, uint32(i+1))
		}
	}
	if len(seqs) == 0 {
		return nil
	}
	kept, gone := make([]uint32, 0, len(v.uids)-len(seqs)), make([]uint32, 0, len(seqs))
	for _, u := range v.uids {
		if drop[u] {
			gone = append(gone, u)
		} else {
			kept = append(kept, u)
		}
	}
	v.uids = kept
	if v.s.qresync() {
		return w.WriteVanished(imap.UIDSet(rangesOf(gone)))
	}
	for _, seq := range seqs {
		if err := w.WriteExpunge(seq); err != nil {
			return err
		}
	}
	return nil
}

func (v *selected) idle(w *imapserver.UpdateWriter, stop <-chan struct{}) error {
	v.dirty = true
	if err := v.poll(w, true); err != nil {
		return err
	}
	for {
		select {
		case <-stop:
			return nil
		case ev, ok := <-v.sub.C:
			if !ok {
				<-stop
				return nil
			}
			if relevant(ev, v.mb.ID) {
				v.dirty = true
			}
			if !v.dirty && !v.sub.Overflowed() {
				continue
			}
			v.dirty = true
			// Let a burst (bulk move, delivery to many) settle into one update.
			select {
			case <-stop:
				return nil
			case <-time.After(50 * time.Millisecond):
			}
			if err := v.poll(w, true); err != nil {
				return err
			}
		}
	}
}

// ---------------------------------------------------------------- message sets

// resolve maps a sequence or UID set to view indexes, ascending and
// deduplicated. Numbers outside the view are ignored.
func (v *selected) resolve(numSet imap.NumSet) []int {
	if imap.IsSearchRes(numSet) {
		numSet = v.searchRes
	}
	n := len(v.uids)
	var idx []int
	switch set := numSet.(type) {
	case imap.SeqSet:
		for _, r := range set {
			start, stop := r.Start, r.Stop
			if start == 0 {
				start = uint32(n)
			}
			if stop == 0 {
				stop = uint32(n)
			}
			if start > stop {
				start, stop = stop, start
			}
			if start == 0 {
				start = 1
			}
			for seq := start; seq <= stop && seq <= uint32(n); seq++ {
				idx = append(idx, int(seq-1))
			}
		}
	case imap.UIDSet:
		last := v.lastUID()
		for _, r := range set {
			start, stop := uint32(r.Start), uint32(r.Stop)
			if start == 0 {
				start = last
			}
			if stop == 0 {
				stop = last
			}
			if start > stop {
				start, stop = stop, start
			}
			lo := sort.Search(n, func(i int) bool { return v.uids[i] >= start })
			for i := lo; i < n && v.uids[i] <= stop; i++ {
				idx = append(idx, i)
			}
		}
	}
	if len(idx) == 0 {
		return nil
	}
	sort.Ints(idx)
	out := idx[:1]
	for _, i := range idx[1:] {
		if i != out[len(out)-1] {
			out = append(out, i)
		}
	}
	return out
}

func (v *selected) uidsOf(idx []int) []uint32 {
	out := make([]uint32, len(idx))
	for i, x := range idx {
		out[i] = v.uids[x]
	}
	return out
}

// loadBatch is how many message rows FETCH, SEARCH and flag polling hold at
// once; a whole large mailbox would cost hundreds of MiB.
var loadBatch = 1000

// eachChanged calls fn with the messages changed since a MODSEQ, in pages
// of loadBatch in UID order.
func (v *selected) eachChanged(ctx context.Context, since uint64, fn func([]*store.Message) error) error {
	var after uint32
	for {
		page, err := v.s.a.Store.ChangedSincePage(ctx, v.mb.ID, since, after, loadBatch)
		if err != nil || len(page) == 0 {
			return err
		}
		if err := fn(page); err != nil {
			return err
		}
		if len(page) < loadBatch {
			return nil
		}
		after = page[len(page)-1].UID
	}
}

// load reads the messages at the given view indexes, one query per run of
// consecutive indexes. Messages expunged meanwhile are simply missing.
func (v *selected) load(ctx context.Context, idx []int) (map[uint32]*store.Message, error) {
	out := make(map[uint32]*store.Message, len(idx))
	for start := 0; start < len(idx); {
		end := start
		for end+1 < len(idx) && idx[end+1] == idx[end]+1 {
			end++
		}
		msgs, err := v.s.a.Store.MessagesByUID(ctx, v.mb.ID, v.uids[idx[start]], v.uids[idx[end]], 0)
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			out[m.UID] = m
		}
		start = end + 1
	}
	return out, nil
}

// ---------------------------------------------------------------- flags

var systemFlags = []struct {
	bit  store.Flags
	flag imap.Flag
}{
	{store.FlagSeen, imap.FlagSeen},
	{store.FlagAnswered, imap.FlagAnswered},
	{store.FlagFlagged, imap.FlagFlagged},
	{store.FlagDeleted, imap.FlagDeleted},
	{store.FlagDraft, imap.FlagDraft},
}

var (
	mailboxFlags = []imap.Flag{imap.FlagSeen, imap.FlagAnswered, imap.FlagFlagged, imap.FlagDeleted, imap.FlagDraft,
		imap.FlagForwarded, imap.FlagJunk, imap.FlagNotJunk, imap.FlagMDNSent}
	permanentFlags = []imap.Flag{imap.FlagSeen, imap.FlagAnswered, imap.FlagFlagged, imap.FlagDeleted, imap.FlagDraft,
		imap.FlagForwarded, imap.FlagJunk, imap.FlagNotJunk, imap.FlagMDNSent, imap.FlagWildcard}
)

func flagsOf(bits store.Flags, keywords []string) []imap.Flag {
	out := make([]imap.Flag, 0, 2+len(keywords))
	for _, f := range systemFlags {
		if bits.Has(f.bit) {
			out = append(out, f.flag)
		}
	}
	for _, k := range keywords {
		out = append(out, imap.Flag(k))
	}
	return out
}

// toStoreFlags splits IMAP flags into system flag bits and keywords.
// \Recent is ignored (it is server-managed and never set here).
func toStoreFlags(flags []imap.Flag) (store.Flags, []string, error) {
	var bits store.Flags
	var kws []string
outer:
	for _, f := range flags {
		if strings.HasPrefix(string(f), `\`) {
			for _, sf := range systemFlags {
				if strings.EqualFold(string(f), string(sf.flag)) {
					bits |= sf.bit
					continue outer
				}
			}
			if strings.EqualFold(string(f), `\Recent`) {
				continue
			}
			return 0, nil, &imap.Error{Type: imap.StatusResponseTypeBad, Text: "Unknown system flag " + string(f)}
		}
		kws = append(kws, string(f))
	}
	if _, err := store.NormalizeKeywords(kws); err != nil {
		return 0, nil, &imap.Error{Type: imap.StatusResponseTypeBad, Text: "Invalid keyword"}
	}
	return bits, kws, nil
}

// ---------------------------------------------------------------- STORE

func (s *session) Store(w *imapserver.FetchWriter, numSet imap.NumSet, flags *imap.StoreFlags, _ *imap.StoreOptions) error {
	v := s.sel
	if v.readOnly {
		return errReadOnly
	}
	ctx, cancel := s.ctx()
	defer cancel()
	idx := v.resolve(numSet)
	if len(idx) == 0 {
		return nil
	}
	bits, kws, err := toStoreFlags(flags.Flags)
	if err != nil {
		return err
	}
	var op store.FlagOp
	switch flags.Op {
	case imap.StoreFlagsAdd:
		op = store.FlagsAdd
	case imap.StoreFlagsDel:
		op = store.FlagsRemove
	default:
		op = store.FlagsReplace
	}
	// CONDSTORE (RFC 7162 section 3.1.3): with UNCHANGEDSINCE only messages
	// not modified since are changed; the others are listed in the MODIFIED
	// response code. No message passes UNCHANGEDSINCE 0.
	unchangedSince, conditional := w.UnchangedSince()
	res := &store.StoreFlagsResult{}
	if conditional && unchangedSince == 0 {
		msgs, err := v.load(ctx, idx)
		if err != nil {
			return err
		}
		for _, i := range idx {
			if msgs[v.uids[i]] != nil {
				res.Failed = append(res.Failed, v.uids[i])
			}
		}
	} else {
		res, err = s.a.Store.StoreFlags(ctx, store.StoreFlagsParams{MailboxID: v.mb.ID, Sel: store.UIDSel{UIDs: v.uidsOf(idx)},
			Op: op, Flags: bits, Keywords: kws, UnchangedSince: unchangedSince})
		if err != nil {
			return storeErr(err)
		}
	}
	if len(res.Changed) > 0 {
		v.own[res.ModSeq] = true
	}
	if len(res.Failed) > 0 {
		var modified imap.NumSet
		if _, isUID := numSet.(imap.UIDSet); isUID {
			var set imap.UIDSet
			for _, uid := range res.Failed {
				set.AddNum(imap.UID(uid))
			}
			modified = set
		} else {
			var set imap.SeqSet
			for _, uid := range res.Failed {
				if i, ok := v.index(uid); ok {
					set.AddNum(uint32(i + 1))
				}
			}
			modified = set
		}
		w.SetModified(modified)
	}
	condStore := s.condStore()
	if flags.Silent {
		if !condStore {
			return nil
		}
		// .SILENT suppresses the flags, not the new MODSEQ.
		for _, c := range res.Changed {
			i, ok := v.index(c.UID)
			if !ok {
				continue
			}
			mw := w.CreateMessage(uint32(i + 1))
			mw.WriteUID(imap.UID(c.UID))
			mw.WriteModSeq(c.ModSeq)
			if err := mw.Close(); err != nil {
				return err
			}
		}
		return nil
	}
	msgs, err := v.load(ctx, idx)
	if err != nil {
		return err
	}
	for _, i := range idx {
		m := msgs[v.uids[i]]
		if m == nil {
			continue
		}
		mw := w.CreateMessage(uint32(i + 1))
		mw.WriteUID(imap.UID(m.UID))
		mw.WriteFlags(flagsOf(m.Flags, m.Keywords))
		if condStore {
			mw.WriteModSeq(m.ModSeq)
		}
		if err := mw.Close(); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------- COPY / MOVE / EXPUNGE

func (s *session) destination(ctx context.Context, name string) (*store.Mailbox, error) {
	mb, err := s.a.Store.MailboxByName(ctx, s.user.ID, name)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errTryCreate
	}
	return mb, err
}

func copyData(dst *store.Mailbox, res []store.CopyResult) *imap.CopyData {
	if len(res) == 0 {
		return nil
	}
	data := &imap.CopyData{UIDValidity: dst.UIDValidity}
	for _, r := range res {
		data.SourceUIDs.AddNum(imap.UID(r.SrcUID))
		data.DestUIDs.AddNum(imap.UID(r.DstUID))
	}
	return data
}

func (s *session) Copy(numSet imap.NumSet, dest string) (*imap.CopyData, error) {
	v := s.sel
	ctx, cancel := s.ctx()
	defer cancel()
	dst, err := s.destination(ctx, dest)
	if err != nil {
		return nil, err
	}
	idx := v.resolve(numSet)
	if len(idx) == 0 {
		return nil, nil
	}
	res, err := s.a.Store.CopyMessages(ctx, v.mb.ID, store.UIDSel{UIDs: v.uidsOf(idx)}, dst.ID)
	if err != nil {
		return nil, storeErr(err)
	}
	if dst.ID == v.mb.ID {
		v.dirty = true
	}
	return copyData(dst, res), nil
}

func (s *session) Move(w *imapserver.MoveWriter, numSet imap.NumSet, dest string) error {
	v := s.sel
	if v.readOnly {
		return errReadOnly
	}
	ctx, cancel := s.ctx()
	defer cancel()
	dst, err := s.destination(ctx, dest)
	if err != nil {
		return err
	}
	if dst.ID == v.mb.ID {
		return no(imap.ResponseCodeCannot, "Source and destination are the same mailbox")
	}
	idx := v.resolve(numSet)
	var res []store.CopyResult
	if len(idx) > 0 {
		if res, err = s.a.Store.MoveMessages(ctx, v.mb.ID, store.UIDSel{UIDs: v.uidsOf(idx)}, dst.ID); err != nil {
			return storeErr(err)
		}
	}
	if err := w.WriteCopyData(copyData(dst, res)); err != nil {
		return err
	}
	moved := make([]uint32, len(res))
	for i, r := range res {
		moved[i] = r.SrcUID
	}
	if len(moved) > 0 {
		v.dirty = true // sync to the new HIGHESTMODSEQ before the tagged OK reports it
	}
	return v.expunged(w, moved)
}

func (s *session) Expunge(w *imapserver.ExpungeWriter, uids *imap.UIDSet) error {
	v := s.sel
	if v.readOnly {
		return errReadOnly
	}
	ctx, cancel := s.ctx()
	defer cancel()
	// Only messages the client knows about: an EXPUNGE for a message it was
	// never told about would corrupt its sequence numbers.
	cand := v.uids
	if uids != nil {
		cand = v.uidsOf(v.resolve(*uids))
	}
	if len(cand) == 0 {
		return nil
	}
	removed, _, err := s.a.Store.Expunge(ctx, store.ExpungeParams{MailboxID: v.mb.ID,
		Sel: store.UIDSel{UIDs: append([]uint32(nil), cand...)}, OnlyDeleted: true})
	if err != nil {
		return storeErr(err)
	}
	if len(removed) > 0 {
		v.dirty = true // sync to the new HIGHESTMODSEQ before the tagged OK reports it
	}
	return v.expunged(w, removed)
}
