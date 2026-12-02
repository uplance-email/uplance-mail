package imap

// CONDSTORE and QRESYNC (RFC 7162) and QUOTA (RFC 9208). The store tracks a
// MODSEQ per message and tombstones for expunged messages, so NOMODSEQ is
// never returned.

import (
	"context"
	"database/sql"
	"errors"
	"sort"

	"github.com/emersion/go-imap/v2"

	"uplancemail/internal/store"
	"uplancemail/internal/third_party/goimap/imapserver"
)

var (
	_ imapserver.SessionCondStore = (*session)(nil)
	_ imapserver.SessionQResync   = (*session)(nil)
	_ imapserver.SessionQuota     = (*session)(nil)
)

// condStore reports whether the client sent a CONDSTORE enabling command:
// from then on every FETCH response which reports flags carries MODSEQ.
func (s *session) condStore() bool { return s.conn.EnabledCaps().Has(imap.CapCondStore) }

// qresync reports whether the client enabled QRESYNC: from then on expunges
// are reported as VANISHED instead of EXPUNGE.
func (s *session) qresync() bool { return s.conn.EnabledCaps().Has(imap.CapQResync) }

// HighestModSeq is the HIGHESTMODSEQ a client may cache: everything up to it
// has been reported to this connection (see selected.reported).
func (s *session) HighestModSeq() uint64 {
	if s.sel == nil {
		return 0
	}
	return s.sel.reported
}

// ---------------------------------------------------------------- UID ranges

// uidRanges resolves "*" in a UID set to last and returns the set's ranges
// sorted and merged.
func uidRanges(set imap.UIDSet, last uint32) []imap.UIDRange {
	out := make([]imap.UIDRange, 0, len(set))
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
		if stop == 0 {
			continue // "*" in an empty mailbox
		}
		if start == 0 {
			start = 1
		}
		out = append(out, imap.UIDRange{Start: imap.UID(start), Stop: imap.UID(stop)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	merged := out[:0]
	for _, r := range out {
		if n := len(merged); n > 0 && uint64(r.Start) <= uint64(merged[n-1].Stop)+1 {
			merged[n-1].Stop = max(merged[n-1].Stop, r.Stop)
			continue
		}
		merged = append(merged, r)
	}
	return merged
}

// inRanges reports whether uid is in sorted, disjoint ranges.
func inRanges(ranges []imap.UIDRange, uid uint32) bool {
	i := sort.Search(len(ranges), func(i int) bool { return uint32(ranges[i].Stop) >= uid })
	return i < len(ranges) && uint32(ranges[i].Start) <= uid
}

// intersectRanges intersects two lists of sorted, disjoint ranges.
func intersectRanges(a, b []imap.UIDRange) []imap.UIDRange {
	var out []imap.UIDRange
	for i, j := 0, 0; i < len(a) && j < len(b); {
		start, stop := max(a[i].Start, b[j].Start), min(a[i].Stop, b[j].Stop)
		if start <= stop {
			out = append(out, imap.UIDRange{Start: start, Stop: stop})
		}
		if a[i].Stop < b[j].Stop {
			i++
		} else {
			j++
		}
	}
	return out
}

// rangesOf turns ascending UIDs into ranges; only consecutive UIDs share one.
func rangesOf(uids []uint32) []imap.UIDRange {
	var out []imap.UIDRange
	for _, u := range uids {
		if n := len(out); n > 0 && uint32(out[n-1].Stop)+1 == u {
			out[n-1].Stop = imap.UID(u)
			continue
		}
		out = append(out, imap.UIDRange{Start: imap.UID(u), Stop: imap.UID(u)})
	}
	return out
}

// gapsOf returns the UIDs in lo..hi which are not in the ascending list uids.
func gapsOf(uids []uint32, lo, hi uint32) []imap.UIDRange {
	var out []imap.UIDRange
	next := uint64(lo) // first UID not yet accounted for
	for _, u := range uids[sort.Search(len(uids), func(i int) bool { return uids[i] >= lo }):] {
		if u > hi {
			break
		}
		if uint64(u) > next {
			out = append(out, imap.UIDRange{Start: imap.UID(next), Stop: imap.UID(u - 1)})
		}
		next = uint64(u) + 1
	}
	if next <= uint64(hi) {
		out = append(out, imap.UIDRange{Start: imap.UID(next), Stop: imap.UID(hi)})
	}
	return out
}

// ---------------------------------------------------------------- QRESYNC

// tombstonesCover reports whether the expunge tombstones still hold every
// expunge with a MODSEQ above since. The store prunes tombstones by age and
// keeps no low-water mark, so this needs proof: either nothing happened
// after since, or a tombstone at or below since survives. MODSEQs grow with
// time, so pruning (oldest first) cannot have removed a younger tombstone
// while keeping that one.
func (v *selected) tombstonesCover(ctx context.Context, since uint64) (bool, error) {
	var one int
	err := v.s.a.Store.Reader().QueryRowContext(ctx,
		`SELECT 1 FROM expunged WHERE mailbox_id = ? AND modseq <= ? LIMIT 1`, v.mb.ID, since).Scan(&one)
	if err == nil {
		return true, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	mb, err := v.s.a.Store.MailboxByID(ctx, v.s.user.ID, v.mb.ID)
	if err != nil {
		return false, err
	}
	return mb.HighestModSeq <= since, nil
}

// vanishedEarlier returns the UIDs for a VANISHED (EARLIER) response: the
// messages expunged with a MODSEQ above since, limited to within (nil = any
// UID). o is the QRESYNC parameter of SELECT, if that is what is answered.
//
// If the tombstones no longer reach back to since, the answer falls back to
// every UID below UIDNEXT which is not in the mailbox, i.e. a full
// resynchronisation of the client's UID list. That is a superset of the
// exact answer, which RFC 7162 section 3.2.10 allows: a client ignores
// VANISHED (EARLIER) UIDs it does not have.
//
// Messages still in the view are never included: those were expunged after
// this connection learnt about them and are reported as VANISHED later.
func (v *selected) vanishedEarlier(ctx context.Context, since uint64, within []imap.UIDRange, o *imapserver.QResyncOptions) (imap.UIDSet, error) {
	covered, err := v.tombstonesCover(ctx, since)
	if err != nil {
		return nil, err
	}
	var gone []imap.UIDRange
	if covered {
		uids, err := v.s.a.Store.ExpungedSince(ctx, v.mb.ID, since)
		if err != nil {
			return nil, err
		}
		unknown := uids[:0]
		for _, u := range uids {
			if _, ok := v.index(u); !ok {
				unknown = append(unknown, u)
			}
		}
		gone = rangesOf(unknown)
	} else {
		// The sequence match data only helps here: with tombstones the exact
		// answer is known anyway.
		lo := uint32(1)
		if o != nil {
			lo = v.seqMatchFloor(o) + 1
		}
		if hi := max(max(v.mb.UIDNext, 1)-1, v.lastUID()); lo != 0 && lo <= hi {
			gone = gapsOf(v.uids, lo, hi)
		}
	}
	if within != nil {
		gone = intersectRanges(gone, within)
	}
	return imap.UIDSet(gone), nil
}

// seqMatchLimit bounds how many numbers of QRESYNC's sequence match data are
// looked at; longer lists are ignored (they are only an optimisation).
const seqMatchLimit = 100_000

// expandRanges lists the numbers of n ranges, or nil if there are more than
// seqMatchLimit of them.
func expandRanges(n int, at func(i int) (start, stop uint32)) []uint32 {
	var out []uint32
	for i := 0; i < n; i++ {
		start, stop := at(i)
		if start == 0 || stop < start || uint64(stop-start) >= seqMatchLimit-uint64(len(out)) {
			return nil
		}
		for num := start; ; num++ {
			out = append(out, num)
			if num == stop {
				break
			}
		}
	}
	return out
}

// seqMatchFloor evaluates QRESYNC's message sequence match data (RFC 7162
// section 3.2.5.2): the client tells which UIDs some sequence numbers had.
// Where such a pair still holds, no message at or below that UID was
// expunged, so the highest such UID is returned (0 if none).
func (v *selected) seqMatchFloor(o *imapserver.QResyncOptions) uint32 {
	seqs := expandRanges(len(o.SeqMatchSeqs), func(i int) (uint32, uint32) {
		return o.SeqMatchSeqs[i].Start, o.SeqMatchSeqs[i].Stop
	})
	uids := expandRanges(len(o.SeqMatchUIDs), func(i int) (uint32, uint32) {
		return uint32(o.SeqMatchUIDs[i].Start), uint32(o.SeqMatchUIDs[i].Stop)
	})
	if len(seqs) == 0 || len(seqs) != len(uids) {
		return 0
	}
	for i := len(seqs) - 1; i >= 0; i-- {
		if n := seqs[i]; n <= uint32(len(v.uids)) && v.uids[n-1] == uids[i] {
			return uids[i]
		}
	}
	return 0
}

// SelectQResync answers the QRESYNC parameter of SELECT/EXAMINE: what was
// expunged and what changed since the client's cached MODSEQ.
func (s *session) SelectQResync(w *imapserver.FetchWriter, o *imapserver.QResyncOptions) error {
	v := s.sel
	if v == nil || o.UIDValidity != v.mb.UIDValidity {
		return nil // the client has to discard its cache and start over
	}
	ctx, cancel := s.ctx()
	defer cancel()

	since := o.ModSeq
	if since > v.modseq {
		// A MODSEQ this mailbox never had: the cache cannot be trusted.
		since = 0
	}
	var known []imap.UIDRange // nil = all messages
	if o.KnownUIDs != nil {
		known = uidRanges(o.KnownUIDs, v.lastUID())
		if known == nil {
			known = []imap.UIDRange{}
		}
	}
	gone, err := v.vanishedEarlier(ctx, since, known, o)
	if err != nil {
		return err
	}
	if err := w.WriteVanishedEarlier(gone); err != nil {
		return err
	}

	return v.eachChanged(ctx, since, func(changed []*store.Message) error {
		for _, m := range changed {
			i, ok := v.index(m.UID)
			if !ok || (known != nil && !inRanges(known, m.UID)) {
				continue
			}
			mw := w.CreateMessage(uint32(i + 1))
			mw.WriteUID(imap.UID(m.UID))
			mw.WriteFlags(flagsOf(m.Flags, m.Keywords))
			mw.WriteModSeq(m.ModSeq)
			if err := mw.Close(); err != nil {
				return err
			}
		}
		return nil
	})
}

// FetchVanished answers UID FETCH's VANISHED modifier: the UIDs of the
// requested set expunged since changedSince.
func (s *session) FetchVanished(w *imapserver.FetchWriter, uids imap.UIDSet, changedSince uint64) error {
	v := s.sel
	if v == nil {
		return nil
	}
	ctx, cancel := s.ctx()
	defer cancel()
	if imap.IsSearchRes(uids) {
		uids = v.searchRes
	}
	// "*" is the highest UID of the mailbox, but the expunged messages asked
	// about may lie above it, so here it stands for any higher UID as well.
	within := uidRanges(uids, 0xffffffff)
	if len(within) == 0 {
		return nil
	}
	gone, err := v.vanishedEarlier(ctx, changedSince, within, nil)
	if err != nil {
		return err
	}
	return w.WriteVanishedEarlier(gone)
}

// ---------------------------------------------------------------- QUOTA

// quotaRoot is the only quota root: the account. Every mailbox belongs to it.
const quotaRoot = ""

// quota reports the account's storage quota in units of 1024 octets (RFC
// 9208 section 5.1). An account without a limit has no limited resource;
// the root is then returned with an empty list. Messages are not limited by
// count, so there is no MESSAGE resource.
func (s *session) quota(ctx context.Context) (*imapserver.QuotaData, error) {
	u, err := s.a.Store.UserByID(ctx, s.user.ID)
	if err != nil {
		return nil, err
	}
	data := &imapserver.QuotaData{Root: quotaRoot}
	if u.QuotaBytes > 0 {
		data.Resources = []imapserver.QuotaResourceData{{
			Type:  imap.QuotaResourceStorage,
			Usage: (max(u.UsedBytes, 0) + 1023) / 1024,
			Limit: u.QuotaBytes / 1024,
		}}
	}
	return data, nil
}

func (s *session) GetQuota(root string) (*imapserver.QuotaData, error) {
	ctx, cancel := s.ctx()
	defer cancel()
	if root != quotaRoot {
		return nil, no(imap.ResponseCodeNonExistent, "No such quota root")
	}
	return s.quota(ctx)
}

func (s *session) GetQuotaRoot(name string) ([]imapserver.QuotaData, error) {
	ctx, cancel := s.ctx()
	defer cancel()
	if _, err := s.mailbox(ctx, name); err != nil {
		return nil, err
	}
	data, err := s.quota(ctx)
	if err != nil {
		return nil, err
	}
	return []imapserver.QuotaData{*data}, nil
}
