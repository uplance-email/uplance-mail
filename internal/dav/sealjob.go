package dav

// The sealing job of phase 3 (docs/E2EE.md, stage D "Phases"). While the
// instance setting "dav.seal" is on, it seals what users with a key stored
// before: every plaintext object (its data and, for a card, the bounded
// summary the web app lists it by) and every plaintext collection name and
// description (enc_props). Only the public key is needed, so it runs whether
// or not the user is signed in, like the mail sealer (internal/sealer).
//
// A batch reads a few objects, seals them outside the writer lock and swaps
// them in one short write transaction, so DAV and web writes go on in
// between. A row that changed after it was read (a write, a move, a delete:
// each moves its modseq) is left alone and read again in the next round.
// A sealed object gets a random ETag and a new modseq, so DAV clients and the
// web app fetch it once more and find the same text; its dav_emails rows go
// and full_name and search are emptied. The job keeps no state of its own:
// what is still plaintext is what is left to do, so after a restart it goes
// on where it stopped.
//
// Storage limits: a sealed object is larger than its plaintext (the OpenPGP
// packets, and a card's sealed summary of up to 8 KiB). The job seals
// whatever the user's DAV storage limit says, because refusing would leave
// plaintext behind. A user who ends up over the limit is logged by id; over
// 1.5 times the limit, the admins also get an alert (EventOverLimit). The
// user can still read, delete and edit; only writes that need more room
// fail.
//
// Removing the plaintext from the files takes two steps. Every connection
// has secure_delete on, so the sealing updates and deletes zero what they
// free; but the replaced pages stay in the WAL until a checkpoint, and free
// space inside a page can still hold pieces of an old row (a test found
// whole cards there). So:
//
//   - when a round finds nothing left it can seal and something was sealed
//     since the last checkpoint, the WAL is checkpointed (Store.Checkpoint,
//     TRUNCATE; the writer lock only for that);
//   - once the backlog is done (nothing plaintext left of any user with a
//     key, but objects that failed), one VACUUM rebuilds the database
//     (Store.Compact, as the mail sealer does): its temporary files go to
//     the data volume, not the OS temp directory (on the RAM-only host a
//     small tmpfs), and it does not start without room for about twice the
//     database. It holds the writer lock for the rebuild; writes wait.
//
// Until that VACUUM, pieces of the plaintext can remain in the database
// file. A failed checkpoint or VACUUM is retried later, waiting twice as
// long after each failure in a row (capped). The flags and the times of
// the last runs are in the settings table, so a restart does not lose them.
// The log gets counts and ids, never names, addresses or content.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/crypt"
	"uplancemail/internal/dav/davcore"
	"uplancemail/internal/events"
	"uplancemail/internal/notices"
	"uplancemail/internal/store"
)

// SettingSeal is the instance setting that switches sealing on ("1"): new
// writes of users with a key, and the job for what they stored before.
const SettingSeal = settingSeal

const (
	// sealPoll is how often an idle job looks for work (and whether
	// "dav.seal" is on).
	sealPoll = time.Minute
	// sealGap is the pause between rounds while work is left: it gives
	// deliveries and DAV writes the writer lock.
	sealGap = 250 * time.Millisecond
	// sealBatch objects (at most about sealBatchBytes of plaintext, at
	// least one object) are sealed per user and round, in one write
	// transaction.
	sealBatch      = 50
	sealBatchBytes = 4 << 20
	// sealCheckpointRetry is the wait after a failed checkpoint; it doubles
	// with every failure in a row, up to sealCheckpointMaxWait.
	sealCheckpointRetry   = time.Minute
	sealCheckpointMaxWait = time.Hour
	// sealCompactRetry is the wait after a failed VACUUM; it doubles with
	// every failure in a row, up to sealCompactMaxWait.
	sealCompactRetry   = 5 * time.Minute
	sealCompactMaxWait = 6 * time.Hour
	// sealReportEvery spaces the progress lines of a long pass.
	sealReportEvery = time.Minute
)

// Settings keys of the job (the settings table survives restarts).
const (
	settingSealCheckpointPending = "dav.sealjob.checkpoint_pending" // "1": something was sealed since the last checkpoint
	settingSealCheckpointLast    = "dav.sealjob.checkpoint_last"    // unix ms of the last completed checkpoint
	settingSealCompactPending    = "dav.sealjob.compact_pending"    // "1": something was sealed since the last VACUUM
	settingSealCompactLast       = "dav.sealjob.compact_last"       // unix ms of the last completed VACUUM
)

// EventOverLimit is published to every admin when sealing took a user's
// contacts and calendars over 1.5 times the storage limit (Data: userId,
// bytes, limit); internal/notify turns it into an alert.
const EventOverLimit events.Type = "dav.over_limit"

// SealCounts counts sealing work: users, objects and collection names.
type SealCounts struct {
	Users       int64 `json:"users"`
	Objects     int64 `json:"objects"`
	Collections int64 `json:"collections"`
}

func (c *SealCounts) add(o SealCounts) {
	c.Users += o.Users
	c.Objects += o.Objects
	c.Collections += o.Collections
}

func (c SealCounts) zero() bool { return c.Objects == 0 && c.Collections == 0 }

// sealJob is the background job. runOnce is safe for concurrent use (calls
// are serialized).
type sealJob struct {
	m   *module
	log *slog.Logger
	now func() time.Time

	// checkpoint is Store.Checkpoint (tests replace it).
	checkpoint func(context.Context) error
	// compact is Store.Compact (tests replace it).
	compact func(context.Context) error

	mu           sync.Mutex
	failed       map[int64]bool // object ids that could not be sealed (until restart)
	pendingSaved bool           // settingSealCheckpointPending is known to be set
	cpFailures   int            // failed checkpoints in a row
	vacFailures  int            // failed VACUUMs in a row
	vacRetryAt   time.Time      // no VACUUM before (after a failed one)
	retryAt      time.Time      // no checkpoint before (after a failed one)
	pass         SealCounts     // sealed since the job last ran out of work
	passUsers    map[int64]bool // whose data the pass sealed (ids only)
	passStart    time.Time
	reported     time.Time

	// beforeWrite runs between sealing a batch and writing it (tests).
	beforeWrite func()
}

func newSealJob(m *module) *sealJob {
	return &sealJob{m: m, log: m.log.With("job", "seal"), now: time.Now, checkpoint: m.st.Checkpoint, compact: m.st.Compact,
		failed: map[int64]bool{}, passUsers: map[int64]bool{}}
}

func (j *sealJob) loop(ctx context.Context) {
	wait := sealPoll // the first round waits too: the server comes up first
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		done, err := j.runOnce(ctx)
		if err != nil && ctx.Err() == nil {
			j.log.Warn("sealing contacts and calendars failed", "err", err)
		}
		wait = sealPoll
		if !done.zero() {
			wait = sealGap // more is waiting: keep going, gently
		}
	}
}

// runOnce seals one batch of every keyed user with plaintext left (while
// "dav.seal" is on) and, when nothing was left to seal, checkpoints the WAL
// if something was sealed since the last checkpoint. It returns what it
// sealed.
func (j *sealJob) runOnce(ctx context.Context) (SealCounts, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	var done SealCounts
	var err error
	if j.m.sealOn(ctx) {
		done, err = j.round(ctx)
	}
	j.report(ctx, done)
	if err != nil || !done.zero() {
		return done, err
	}
	if compacted, err := j.maybeCompact(ctx); err != nil || compacted {
		return done, err // a VACUUM ends with a checkpoint
	}
	return done, j.maybeCheckpoint(ctx)
}

func (j *sealJob) round(ctx context.Context) (SealCounts, error) {
	var done SealCounts
	users, err := j.usersToSeal(ctx)
	if err != nil {
		return done, err
	}
	for _, uid := range users {
		c, err := j.sealUser(ctx, uid)
		done.add(c)
		if ctx.Err() != nil {
			return done, ctx.Err()
		}
		if err != nil {
			// One user's trouble (a damaged key, say) must not hold up the
			// others; the user is tried again next round.
			j.log.Warn("cannot seal a user's contacts and calendars", "user", uid, "err", err)
		}
	}
	return done, nil
}

// report logs the progress of a pass (at most every sealReportEvery) and
// its totals when it ends: counts only.
func (j *sealJob) report(ctx context.Context, done SealCounts) {
	now := j.now()
	if !done.zero() {
		if j.pass.zero() {
			j.passStart, j.reported = now, now
		}
		j.pass.add(done)
		if now.Sub(j.reported) < sealReportEvery {
			return
		}
		j.reported = now
		left, err := SealBacklog(ctx, j.m.st)
		if err != nil {
			return
		}
		j.log.Info("sealing contacts and calendars", "objects", j.pass.Objects, "collections", j.pass.Collections,
			"objects_left", left.Objects, "users_left", left.Users)
		return
	}
	if j.pass.zero() {
		return
	}
	j.log.Info("sealed stored contacts and calendars", "objects", j.pass.Objects, "collections", j.pass.Collections,
		"users", len(j.passUsers), "failed", len(j.failed), "took", now.Sub(j.passStart).Round(time.Second))
	j.pass = SealCounts{}
	clear(j.passUsers)
}

// usersToSeal lists users with an active key who still have a plaintext
// object or collection name.
func (j *sealJob) usersToSeal(ctx context.Context) ([]int64, error) {
	rows, err := j.m.st.Reader().QueryContext(ctx, `SELECT DISTINCT k.user_id FROM user_keys k WHERE k.active = 1 AND (
		EXISTS (SELECT 1 FROM dav_objects o WHERE o.user_id = k.user_id AND o.sealed = 0)
		OR EXISTS (SELECT 1 FROM dav_collections c WHERE c.user_id = k.user_id AND c.enc_props IS NULL))
		ORDER BY k.user_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// sealUser seals the plaintext collection names and one batch of plaintext
// objects of a user. Once nothing of the user is plaintext, the address
// rows left behind go too.
func (j *sealJob) sealUser(ctx context.Context, userID int64) (c SealCounts, err error) {
	pub, err := j.m.st.ActivePublicKey(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return c, nil // the key went in between
	}
	if err != nil {
		return c, err
	}
	dropped := int64(0)
	defer func() {
		if !c.zero() {
			c.Users = 1
			j.passUsers[userID] = true
		}
		if !c.zero() || dropped > 0 {
			if perr := j.markPending(context.WithoutCancel(ctx)); perr != nil {
				j.log.Warn("cannot record that the WAL needs a checkpoint", "err", perr)
			}
		}
	}()
	if c.Collections, err = j.sealCollections(ctx, userID, pub); err != nil {
		return c, err
	}
	if c.Objects, err = j.sealObjects(ctx, userID, pub); err != nil {
		return c, err
	}
	var left int64
	if err := j.m.st.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM dav_objects WHERE user_id = ? AND sealed = 0`, userID).
		Scan(&left); err != nil {
		return c, err
	}
	if left > 0 || c.Objects == 0 {
		return c, nil
	}
	// The last plaintext object of the user was sealed in this round: no
	// address row of the user may be left (each sealed card's went with it;
	// this also takes rows a plaintext card left behind).
	err = j.m.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM dav_emails WHERE user_id = ? AND NOT EXISTS (
			SELECT 1 FROM dav_objects o WHERE o.id = dav_emails.object_id AND o.sealed = 0)`, userID)
		if err == nil {
			dropped, _ = res.RowsAffected()
		}
		return err
	})
	if err != nil {
		return c, err
	}
	count, bytes, err := j.m.usage(ctx, userID)
	if err != nil {
		return c, err
	}
	j.log.Info("all contacts and calendars of a user are sealed", "user", userID, "objects", count, "bytes", bytes)
	limit := j.m.lim.maxUserBytes
	if bytes > limit {
		j.log.Warn("user over the contacts and calendars storage limit after sealing", "user", userID,
			"bytes", bytes, "limit", limit)
	}
	if bytes*2 > limit*3 {
		if err := j.alertAdmins(ctx, userID, bytes, limit); err != nil {
			j.log.Warn("cannot alert the admins", "user", userID, "err", err)
		}
	}
	if bytes > limit {
		// The account learns it too, with what to do (once: this runs
		// when the user's last plaintext object was sealed).
		err := j.m.st.Write(ctx, func(tx *store.Tx) error {
			_, err := notices.Add(ctx, tx, notices.Notice{UserID: userID, Kind: notices.KindContactsOverLimit,
				Ref: "dav:" + strconv.FormatInt(userID, 10), Facts: notices.Facts{Bytes: bytes, Limit: limit}})
			return err
		})
		if err != nil {
			j.log.Warn("cannot tell the user about the storage limit", "user", userID, "err", err)
		}
	}
	return c, nil
}

// alertAdmins publishes EventOverLimit to every active admin (one alert in
// internal/notify): sealing took the user far over the storage limit.
func (j *sealJob) alertAdmins(ctx context.Context, userID, bytes, limit int64) error {
	return j.m.st.Write(ctx, func(tx *store.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM users WHERE is_admin = 1 AND status = 'active'`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return err
			}
			tx.Emit(events.Event{Type: EventOverLimit, UserID: id,
				Data: map[string]any{"userId": userID, "bytes": bytes, "limit": limit}})
		}
		return rows.Err()
	})
}

// sameKey reports, inside the write transaction, whether pub is still the
// user's active key: data sealed to a key that was replaced in between is
// not written (the next round seals to the new one).
func sameKey(ctx context.Context, tx *store.Tx, userID int64, pub *crypt.PublicKey) (bool, error) {
	var fp string
	err := tx.QueryRowContext(ctx, `SELECT fingerprint FROM user_keys WHERE user_id = ? AND active = 1`, userID).Scan(&fp)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && strings.EqualFold(fp, pub.Fingerprint), err
}

// sealCollections seals the display name and description of every plaintext
// collection of the user into enc_props. A collection renamed in between
// is left for the next round.
func (j *sealJob) sealCollections(ctx context.Context, userID int64, pub *crypt.PublicKey) (int64, error) {
	type item struct {
		id               int64
		kind, name, desc string
		enc              []byte
	}
	rows, err := j.m.st.Reader().QueryContext(ctx, `SELECT id, kind, display_name, description FROM dav_collections
		WHERE user_id = ? AND enc_props IS NULL ORDER BY id`, userID)
	if err != nil {
		return 0, err
	}
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.id, &it.kind, &it.name, &it.desc); err != nil {
			rows.Close()
			return 0, err
		}
		items = append(items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(items) == 0 {
		return 0, err
	}
	for i := range items {
		b, err := json.Marshal(collProps{DisplayName: items[i].name, Description: items[i].desc})
		if err != nil {
			return 0, err
		}
		if items[i].enc, err = pub.SealBytes(b); err != nil {
			return 0, err
		}
	}
	var n int64
	err = j.m.st.Write(ctx, func(tx *store.Tx) error {
		n = 0
		if ok, err := sameKey(ctx, tx, userID, pub); !ok || err != nil {
			return err
		}
		for _, it := range items {
			// Moves the CTag like any change of the collection's properties.
			res, err := tx.ExecContext(ctx, `UPDATE dav_collections SET enc_props = ?, display_name = '', description = '',
				sync_seq = sync_seq + 1, updated_at = ?
				WHERE id = ? AND user_id = ? AND enc_props IS NULL AND display_name = ? AND description = ?`,
				it.enc, tx.Now(), it.id, userID, it.name, it.desc)
			if err != nil {
				return err
			}
			if k, _ := res.RowsAffected(); k == 1 {
				n++
				emit(tx, &collection{ID: it.id, UserID: userID, Kind: it.kind})
			}
		}
		return nil
	})
	return n, err
}

// plainObject is a plaintext object read for sealing, and then its sealed
// form.
type plainObject struct {
	id, coll, modseq int64
	kind, component  string
	fullName         string
	data             []byte // plaintext, then the OpenPGP message
	summary          []byte // a card's sealed summary
	etag             string
}

// plainBatch reads the next plaintext objects of the user (oldest first,
// leaving out those that failed): at most sealBatch, and no more once
// sealBatchBytes of plaintext are read.
func (j *sealJob) plainBatch(ctx context.Context, userID int64) ([]*plainObject, error) {
	rows, err := j.m.st.Reader().QueryContext(ctx, `SELECT o.id, o.collection_id, o.modseq, c.kind, o.component, o.full_name, o.data
		FROM dav_objects o JOIN dav_collections c ON c.id = o.collection_id
		WHERE o.user_id = ? AND o.sealed = 0 ORDER BY o.id LIMIT ?`, userID, sealBatch+len(j.failed))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*plainObject
	var size int
	for rows.Next() && len(out) < sealBatch && size < sealBatchBytes {
		var o plainObject
		if err := rows.Scan(&o.id, &o.coll, &o.modseq, &o.kind, &o.component, &o.fullName, &o.data); err != nil {
			return nil, err
		}
		if j.failed[o.id] {
			continue
		}
		size += len(o.data)
		out = append(out, &o)
	}
	return out, rows.Err()
}

// summaryJSON is the summary sealed next to a card: davcore's
// SealedSummaryOf, or for a card that no longer parses (stored before the
// checks of today) one with its name only; the card itself keeps everything.
func summaryJSON(data []byte, fullName string) ([]byte, error) {
	var sum davcore.Summary
	if cards, _ := davcore.DecodeVCards(data); len(cards) > 0 {
		sum = davcore.SealedSummaryOf(cards[0])
	} else {
		sum = davcore.Summary{Fields: davcore.Fields{FullName: davcore.LimitStr(fullName, davcore.MaxNameLen),
			Emails: []davcore.TypedValue{}, Phones: []davcore.TypedValue{}, Addresses: []davcore.Address{}, URLs: []string{}}}
	}
	return davcore.MarshalSummary(sum)
}

// sealObject seals o's data and, for a card, its summary, in place.
func sealObject(pub *crypt.PublicKey, o *plainObject) error {
	if o.component == "VCARD" {
		b, err := summaryJSON(o.data, o.fullName)
		if err != nil {
			return err
		}
		if o.summary, err = pub.SealBytes(b); err != nil {
			return err
		}
	}
	ct, err := pub.SealBytes(o.data)
	if err != nil {
		return err
	}
	o.data, o.etag, o.fullName = ct, randomETag(), ""
	return nil
}

// sealObjects seals one batch of the user's plaintext objects. The storage
// limits are not checked (see the top of the file).
func (j *sealJob) sealObjects(ctx context.Context, userID int64, pub *crypt.PublicKey) (int64, error) {
	batch, err := j.plainBatch(ctx, userID)
	if err != nil || len(batch) == 0 {
		return 0, err
	}
	sealed := batch[:0]
	for _, o := range batch {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if err := sealObject(pub, o); err != nil {
			j.failed[o.id] = true
			j.log.Warn("cannot seal a contact or calendar object; skipped until restart", "user", userID, "object", o.id, "err", err)
			continue
		}
		sealed = append(sealed, o)
	}
	if len(sealed) == 0 {
		return 0, nil
	}
	if j.beforeWrite != nil {
		j.beforeWrite()
	}
	var n int64
	err = j.m.st.Write(ctx, func(tx *store.Tx) error {
		n = 0
		if ok, err := sameKey(ctx, tx, userID, pub); !ok || err != nil {
			return err
		}
		touched := map[int64]string{}
		for _, o := range sealed {
			var coll, seq int64
			var isSealed bool
			err := tx.QueryRowContext(ctx, `SELECT collection_id, modseq, sealed FROM dav_objects WHERE id = ? AND user_id = ?`,
				o.id, userID).Scan(&coll, &seq, &isSealed)
			if errors.Is(err, sql.ErrNoRows) {
				continue // deleted in between
			}
			if err != nil {
				return err
			}
			if isSealed || coll != o.coll || seq != o.modseq {
				continue // written or moved in between: read again next round
			}
			// A new modseq (and so a new sync token and CTag): clients
			// fetch the object once more, under its new ETag.
			newSeq, err := bumpSeq(ctx, tx, coll)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE dav_objects SET data = ?, sealed = 1, enc_summary = ?, stored_size = ?, etag = ?,
				modseq = ?, full_name = '', search = '' WHERE id = ?`,
				o.data, o.summary, int64(len(o.data)+len(o.summary)), o.etag, newSeq, o.id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM dav_emails WHERE object_id = ?`, o.id); err != nil {
				return err
			}
			touched[coll] = o.kind
			n++
		}
		for id, kind := range touched {
			emit(tx, &collection{ID: id, UserID: userID, Kind: kind})
		}
		return nil
	})
	return n, err
}

// maybeCheckpoint runs Store.Checkpoint when the persisted flag says it is
// needed. Any failure (a reader kept it busy, a full disk) makes it wait
// before the next try: sealCheckpointRetry, doubled with every failure in
// a row, at most sealCheckpointMaxWait.
func (j *sealJob) maybeCheckpoint(ctx context.Context) error {
	now := j.now()
	if now.Before(j.retryAt) {
		return nil
	}
	v, _, err := j.m.st.GetSetting(ctx, settingSealCheckpointPending)
	if err != nil || v != "1" {
		return err
	}
	if err := j.checkpoint(ctx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		j.cpFailures++
		wait := backoff(j.cpFailures, sealCheckpointRetry, sealCheckpointMaxWait)
		j.retryAt = now.Add(wait)
		j.log.Warn("WAL checkpoint after sealing failed; trying again later", "retry_in", wait, "failures", j.cpFailures, "err", err)
		return nil
	}
	j.cpFailures, j.retryAt = 0, time.Time{}
	done := j.now()
	if err := j.m.st.SetSetting(ctx, settingSealCheckpointLast, strconv.FormatInt(done.UnixMilli(), 10)); err != nil {
		return err
	}
	if err := j.m.st.DeleteSetting(ctx, settingSealCheckpointPending); err != nil {
		return err
	}
	j.pendingSaved = false
	j.log.Info("WAL checkpointed after sealing contacts and calendars", "took", done.Sub(now).Round(time.Millisecond))
	return nil
}

// backoff is how long to wait after the n-th failure in a row: base,
// doubled with every further failure, at most limit.
func backoff(n int, base, limit time.Duration) time.Duration {
	if n > 20 {
		return limit
	}
	return min(base<<(n-1), limit)
}

// maybeCompact runs one Store.Compact (VACUUM) when something was sealed
// since the last one and nothing is left to seal: the backlog of every user
// with a key is done (objects that failed aside). It reports whether it
// ran. A failure (no room, a busy checkpoint, anything) waits before the
// next try, see backoff.
func (j *sealJob) maybeCompact(ctx context.Context) (bool, error) {
	now := j.now()
	if now.Before(j.vacRetryAt) {
		return false, nil
	}
	v, _, err := j.m.st.GetSetting(ctx, settingSealCompactPending)
	if err != nil || v != "1" {
		return false, err
	}
	left, err := SealBacklog(ctx, j.m.st)
	if err != nil {
		return false, err
	}
	if left.Collections > 0 || left.Objects > int64(len(j.failed)) {
		return false, nil // not done yet: checkpoints until it is
	}
	if err := j.compact(ctx); err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		j.vacFailures++
		wait := backoff(j.vacFailures, sealCompactRetry, sealCompactMaxWait)
		j.vacRetryAt = now.Add(wait)
		j.log.Warn("database compaction after sealing failed; trying again later", "retry_in", wait, "failures", j.vacFailures, "err", err)
		return false, nil
	}
	j.vacFailures, j.vacRetryAt = 0, time.Time{}
	done := j.now()
	ms := strconv.FormatInt(done.UnixMilli(), 10)
	for _, kv := range [][2]string{{settingSealCompactLast, ms}, {settingSealCheckpointLast, ms}} {
		if err := j.m.st.SetSetting(ctx, kv[0], kv[1]); err != nil {
			return true, err
		}
	}
	for _, k := range []string{settingSealCompactPending, settingSealCheckpointPending} {
		if err := j.m.st.DeleteSetting(ctx, k); err != nil {
			return true, err
		}
	}
	j.pendingSaved = false
	j.log.Info("database compacted after sealing contacts and calendars", "took", done.Sub(now).Round(time.Millisecond))
	return true, nil
}

// markPending persists that a checkpoint and, once the backlog is done, a
// VACUUM are needed.
func (j *sealJob) markPending(ctx context.Context) error {
	if j.pendingSaved {
		return nil
	}
	for _, k := range []string{settingSealCheckpointPending, settingSealCompactPending} {
		if err := j.m.st.SetSetting(ctx, k, "1"); err != nil {
			return err
		}
	}
	j.pendingSaved = true
	return nil
}

// SealBacklog counts what users with an active key still have in plaintext:
// objects, collection names, and the users they belong to. With "dav.seal"
// on, the job works it off.
func SealBacklog(ctx context.Context, st *store.Store) (SealCounts, error) {
	var c SealCounts
	err := st.Reader().QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM dav_objects o WHERE o.sealed = 0
			AND EXISTS (SELECT 1 FROM user_keys k WHERE k.user_id = o.user_id AND k.active = 1)),
		(SELECT COUNT(*) FROM dav_collections c WHERE c.enc_props IS NULL
			AND EXISTS (SELECT 1 FROM user_keys k WHERE k.user_id = c.user_id AND k.active = 1)),
		(SELECT COUNT(*) FROM user_keys k WHERE k.active = 1 AND (
			EXISTS (SELECT 1 FROM dav_objects o WHERE o.user_id = k.user_id AND o.sealed = 0)
			OR EXISTS (SELECT 1 FROM dav_collections c WHERE c.user_id = k.user_id AND c.enc_props IS NULL)))`).
		Scan(&c.Objects, &c.Collections, &c.Users)
	return c, err
}

// AppPasswordsWithoutKey counts the app passwords of users with an active
// key that open none of the account's keys (made before the account had
// one): while "dav.seal" is on, CardDAV and CalDAV refuse them, as IMAP
// does, with the hint to create a new app password.
func AppPasswordsWithoutKey(ctx context.Context, st *store.Store) (passwords, users int64, err error) {
	err = st.Reader().QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT a.user_id) FROM app_passwords a
		WHERE EXISTS (SELECT 1 FROM user_keys k WHERE k.user_id = a.user_id AND k.active = 1)
		AND NOT EXISTS (SELECT 1 FROM key_slots s WHERE s.user_id = a.user_id AND s.kind = 'app' AND s.ref = CAST(a.id AS TEXT))`).
		Scan(&passwords, &users)
	return passwords, users, err
}

// SealProjection estimates what sealing the backlog does to the storage of
// the users with a key (sealed data is larger: OpenPGP packets, and a
// card's sealed summary).
type SealProjection struct {
	Users       int64 // users with plaintext objects left
	PlainBytes  int64 // what those objects take now
	SealedBytes int64 // about what they take sealed
	OverLimit   int64 // users who would end up over maxUserBytes
	OverAlert   int64 // of those, over 1.5 times it (the admins get an alert)
}

// ProjectSealing estimates the storage after sealing for every user with an
// active key and plaintext objects: per object the plaintext plus the
// OpenPGP overhead of a message to the user's key, for a card also its
// summary as the job builds it. It reads every plaintext object once: for
// the switch-on command, not for a request path.
func ProjectSealing(ctx context.Context, st *store.Store, maxUserBytes int64) (*SealProjection, error) {
	rows, err := st.Reader().QueryContext(ctx, `SELECT DISTINCT k.user_id FROM user_keys k WHERE k.active = 1
		AND EXISTS (SELECT 1 FROM dav_objects o WHERE o.user_id = k.user_id AND o.sealed = 0) ORDER BY k.user_id`)
	if err != nil {
		return nil, err
	}
	var users []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		users = append(users, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	p := &SealProjection{}
	for _, uid := range users {
		pub, err := st.ActivePublicKey(ctx, uid)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		empty, err := pub.SealBytes(nil)
		if err != nil {
			return nil, err
		}
		overhead := int64(len(empty))
		var used int64
		if err := st.Reader().QueryRowContext(ctx, `SELECT COALESCE(SUM(COALESCE(stored_size, size)), 0) FROM dav_objects WHERE user_id = ?`,
			uid).Scan(&used); err != nil {
			return nil, err
		}
		plain, sealed, err := projectUser(ctx, st, uid, overhead)
		if err != nil {
			return nil, err
		}
		p.Users++
		p.PlainBytes += plain
		p.SealedBytes += sealed
		after := used - plain + sealed
		if after > maxUserBytes {
			p.OverLimit++
		}
		if after*2 > maxUserBytes*3 {
			p.OverAlert++
		}
	}
	return p, nil
}

// projectUser sums the plaintext objects of a user as stored now and as
// they would be stored sealed.
func projectUser(ctx context.Context, st *store.Store, userID, overhead int64) (plain, sealed int64, err error) {
	rows, err := st.Reader().QueryContext(ctx, `SELECT component, full_name, data FROM dav_objects WHERE user_id = ? AND sealed = 0`, userID)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var comp, name string
		var data []byte
		if err := rows.Scan(&comp, &name, &data); err != nil {
			return 0, 0, err
		}
		plain += int64(len(data))
		sealed += int64(len(data)) + overhead
		if comp == "VCARD" {
			b, err := summaryJSON(data, name)
			if err != nil {
				return 0, 0, err
			}
			sealed += int64(len(b)) + overhead
		}
	}
	return plain, sealed, rows.Err()
}
