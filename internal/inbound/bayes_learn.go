package inbound

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"time"

	"github.com/emersion/go-message/textproto"

	"uplancemail/internal/crypt"
	"uplancemail/internal/events"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
)

// Training signals, all user-initiated:
//
//   - webmail "Mark as spam" / "Not spam" (event webmail.spam_feedback):
//     confirms the message wherever it is, also mail the filter filed;
//   - IMAP (or web) moves and copies into Junk -> spam, out of Junk into
//     anything but Trash -> ham (store events message.moved / .copied);
//   - the decrypted copy of a sealed message the browser sends with the
//     webmail action (event webmail.train_raw). The server cannot verify
//     it, so it trains the user's own model only, not the global one.
//
// Delivery appends and never moves, so mail the filter files into Junk is
// not learned until the user confirms it. A message trained the other way
// before is unlearned first. Once, the models are bootstrapped from the
// users' existing Junk (only what users put there) and INBOX, bounded.

// eventSpamFeedback mirrors webmail.EventSpamFeedback (decoded from JSON so
// the packages stay independent).
const eventSpamFeedback events.Type = "webmail.spam_feedback"

// eventTrainRaw mirrors webmail.EventTrainRaw: the browser decrypted a
// sealed message and sent it for training (docs/E2EE.md, stage B). Its data
// implements rawTraining; the message is only held in RAM.
const eventTrainRaw events.Type = "webmail.train_raw"

type rawTraining interface {
	TrainRaw() (m *store.Message, raw []byte, spam bool)
}

// rawReleaser is implemented by raw training data that counts against the
// web module's memory budget: Release gives the bytes back once the job is
// done or dropped.
type rawReleaser interface{ Release() }

const (
	bayesQueueSize     = 10000
	bayesMaxReadBytes  = 4 << 20 // bytes of a stored message read for training
	bootstrapKey       = "inbound.bayes.bootstrapped"
	bootstrapPerClass  = 200   // per user and class
	bootstrapMaxTotal  = 10000 // messages over all users
	trainSourceWebmail = "webmail"
	trainSourceMove    = "move"
	trainSourceCopy    = "copy"
	trainSourceBoot    = "bootstrap"
	trainSourceBrowser = "browser" // decrypted in the browser, unverifiable: the user's model only
)

type trainJob struct {
	userID int64
	ids    []int64 // messages.id
	spam   bool
	source string
	// The keyring of the session that gave the signal: sealed messages are
	// only trained with it, while the job is queued (never stored).
	kr *crypt.Keyring
	// raw: the decrypted message msg, from the browser (never stored). msg
	// is a snapshot taken at the request: a move right after (spam → Junk)
	// changes the message id, not its blob.
	raw []byte
	msg *store.Message
	// release gives raw's bytes back to the sender's budget (nil = none).
	release func()
}

// done releases what the job holds.
func (j *trainJob) done() {
	if j.release != nil {
		j.release()
		j.release = nil
	}
}

// eventKeyring is implemented by event data that carries the session's
// keyring (store.TransferEvent, webmail.SpamFeedback).
type eventKeyring interface{ EventKeyring() *crypt.Keyring }

func keyringOf(data any) *crypt.Keyring {
	if k, ok := data.(eventKeyring); ok {
		return k.EventKeyring()
	}
	return nil
}

// learner turns signals into training, in the background.
type learner struct {
	svc     *service
	jobs    chan trainJob
	pending atomic.Int64 // queued + running messages
	booted  chan struct{}

	perClass, maxTotal int // bootstrap bounds (tests lower them)
}

func newLearner(svc *service) *learner {
	return &learner{svc: svc, jobs: make(chan trainJob, bayesQueueSize), booted: make(chan struct{}),
		perClass: bootstrapPerClass, maxTotal: bootstrapMaxTotal}
}

// start subscribes to the bus and runs the pump and the worker.
func (l *learner) start(bus *events.Bus, goFn func(string, func() error)) {
	sub := bus.SubscribeAll(4096)
	goFn("inbound-bayes-events", func() error {
		defer sub.Close()
		for {
			select {
			case <-l.svc.done:
				return nil
			case ev, ok := <-sub.C:
				if !ok {
					return nil
				}
				if sub.Overflowed() {
					l.svc.log.Warn("bayes: events dropped, some training signals lost")
				}
				if j, ok := jobFromEvent(ev); ok {
					l.enqueue(j)
				} else if r, ok := ev.Data.(rawReleaser); ok && ev.Type == eventTrainRaw {
					r.Release()
				}
			}
		}
	})
	goFn("inbound-bayes-learn", func() error {
		l.bootstrapOnce()
		close(l.booted)
		for {
			select {
			case <-l.svc.done:
				return nil
			case j := <-l.jobs:
				l.run(j)
			}
		}
	})
}

func (l *learner) enqueue(j trainJob) {
	if !l.svc.bayes.settings().Learn {
		j.done()
		return
	}
	l.pending.Add(int64(len(j.ids)))
	select {
	case l.jobs <- j:
	default:
		l.pending.Add(-int64(len(j.ids)))
		j.done()
		l.svc.log.Warn("bayes: training queue full, signal dropped", "user", j.userID)
	}
}

// jobFromEvent maps a bus event to a training job.
func jobFromEvent(ev events.Event) (trainJob, bool) {
	switch ev.Type {
	case store.EventMessagesMoved, store.EventMessagesCopied:
		t, ok := ev.Data.(*store.TransferEvent)
		if !ok || len(t.Messages) == 0 {
			return trainJob{}, false
		}
		var spam bool
		switch {
		case t.ToSpecialUse == store.SpecialJunk && t.FromSpecialUse != store.SpecialJunk:
			spam = true
		case t.FromSpecialUse == store.SpecialJunk && t.ToSpecialUse != store.SpecialJunk && t.ToSpecialUse != store.SpecialTrash:
			spam = false
		default:
			return trainJob{}, false
		}
		src := trainSourceMove
		if ev.Type == store.EventMessagesCopied {
			src = trainSourceCopy
		}
		j := trainJob{userID: ev.UserID, spam: spam, source: src, kr: t.EventKeyring()}
		for _, m := range t.Messages {
			j.ids = append(j.ids, m.DstID)
		}
		return j, true
	case eventTrainRaw:
		t, ok := ev.Data.(rawTraining)
		if !ok {
			return trainJob{}, false
		}
		m, raw, spam := t.TrainRaw()
		if m == nil || m.UserID != ev.UserID || len(raw) == 0 {
			return trainJob{}, false
		}
		j := trainJob{userID: ev.UserID, ids: []int64{m.ID}, spam: spam, source: trainSourceBrowser, raw: raw, msg: m}
		if r, ok := ev.Data.(rawReleaser); ok {
			j.release = r.Release
		}
		return j, true
	case eventSpamFeedback:
		raw, err := json.Marshal(ev.Data)
		if err != nil {
			return trainJob{}, false
		}
		var fb struct {
			Spam bool    `json:"spam"`
			IDs  []int64 `json:"ids"`
		}
		if json.Unmarshal(raw, &fb) != nil || len(fb.IDs) == 0 {
			return trainJob{}, false
		}
		return trainJob{userID: ev.UserID, ids: fb.IDs, spam: fb.Spam, source: trainSourceWebmail, kr: keyringOf(ev.Data)}, true
	}
	return trainJob{}, false
}

func (l *learner) run(j trainJob) {
	defer j.done()
	for _, id := range j.ids {
		select {
		case <-l.svc.done:
			l.pending.Add(-1)
			continue
		default:
		}
		ctx, cancel := context.WithTimeout(crypt.WithKeyring(context.Background(), j.kr), 30*time.Second)
		var err error
		if j.msg != nil {
			_, err = l.trainRaw(ctx, j.msg, j.raw, j.spam, j.source)
		} else if m, e := l.svc.st.MessageByID(ctx, j.userID, id); e != nil {
			err = e
		} else {
			_, err = l.trainMessage(ctx, m, j.spam, j.source)
		}
		cancel()
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			l.svc.log.Warn("bayes training", "user", j.userID, "message", id, "err", err)
		}
		l.pending.Add(-1)
	}
}

// trainMessage tokenizes a stored message and trains it; corrections of the
// classifier's verdict at delivery are counted for the accuracy figures.
func (l *learner) trainMessage(ctx context.Context, m *store.Message, spam bool, source string) (trainOutcome, error) {
	h, body, err := l.load(ctx, m)
	if errors.Is(err, crypt.ErrLocked) {
		return trainUnchanged, nil // sealed, and the signal came without a session keyring
	}
	if err != nil {
		return trainUnchanged, err
	}
	return l.trainParsed(ctx, m, h, body, spam, true, source)
}

// trainRaw trains a message from bytes the browser decrypted (the stored
// blob is sealed); m keys the training (its blob id), raw is dropped after.
// The server cannot check that raw is that message, so it trains only the
// user's own model, never the shared one.
func (l *learner) trainRaw(ctx context.Context, m *store.Message, raw []byte, spam bool, source string) (trainOutcome, error) {
	if len(raw) > bayesMaxReadBytes {
		raw = raw[:bayesMaxReadBytes]
	}
	h, body, err := parseForTraining(raw)
	if err != nil {
		return trainUnchanged, err
	}
	return l.trainParsed(ctx, m, h, body, spam, false, source)
}

// trainParsed trains a tokenized message and counts the corrections; shared
// says whether it may reach the global model (see bayes.train).
func (l *learner) trainParsed(ctx context.Context, m *store.Message, h textproto.Header, body *mailmsg.Body, spam, shared bool, source string) (trainOutcome, error) {
	out, err := l.svc.bayes.train(ctx, m.UserID, m.BlobID, hashTokens(tokenize(h, body, l.svc.hostname)), spam, shared, source)
	if err != nil {
		return out, err
	}
	if out == trainUnchanged || source == trainSourceBoot {
		return out, nil
	}
	if spam {
		l.svc.stats.inc(statBayesLearnSpam)
	} else {
		l.svc.stats.inc(statBayesLearnHam)
	}
	if out == trainLearned {
		if p, ok := parseBayesHeader(h.Get("X-Spam-Bayes")); ok {
			switch c := bayesClass(p); {
			case spam && c == "ham":
				l.svc.stats.inc(statBayesFalseNeg)
			case !spam && c == "spam":
				l.svc.stats.inc(statBayesFalsePos)
			case spam && c == "unsure", !spam && c == "unsure":
				l.svc.stats.inc(statBayesUnsureFix)
			}
		}
	}
	return out, nil
}

// load reads the header and (bounded) body of a stored message. A sealed
// one needs the keyring in ctx.
func (l *learner) load(ctx context.Context, m *store.Message) (textproto.Header, *mailmsg.Body, error) {
	f, err := l.svc.st.OpenMessage(ctx, m)
	if err != nil {
		return textproto.Header{}, nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, bayesMaxReadBytes))
	f.Close()
	if err != nil {
		return textproto.Header{}, nil, err
	}
	return parseForTraining(data)
}

// parseForTraining reads the header and body of (the start of) a message.
func parseForTraining(data []byte) (textproto.Header, *mailmsg.Body, error) {
	h, err := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(data)))
	if err != nil {
		return textproto.Header{}, nil, err
	}
	body, err := mailmsg.ParseBody(bytes.NewReader(data))
	if err != nil {
		body = nil // header tokens only
	}
	return h, body, nil
}

// filedByFilter reports whether our verdict put the message into Junk.
func filedByFilter(h textproto.Header) bool {
	return strings.EqualFold(strings.TrimSpace(h.Get("X-Spam-Flag")), "YES")
}

// bootstrapOnce trains every model from existing mail the first time the
// learning filter runs.
func (l *learner) bootstrapOnce() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-l.svc.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	if _, ok, err := l.svc.st.GetSetting(ctx, bootstrapKey); err != nil || ok {
		return
	}
	if !l.svc.bayes.settings().Learn {
		return
	}
	n, err := l.bootstrap(ctx)
	if err != nil {
		l.svc.log.Warn("bayes bootstrap", "err", err, "trained", n)
		return
	}
	if err := l.svc.st.SetSetting(ctx, bootstrapKey, l.svc.now().UTC().Format(time.RFC3339)); err != nil {
		l.svc.log.Warn("bayes bootstrap", "err", err)
	}
	if n > 0 {
		l.svc.log.Info("bayes bootstrap done", "messages", n)
	}
}

// bootstrap trains, per user, the newest messages of Junk that the user put
// there (moved in, or marked $Junk; not the filter's own filing) as spam and
// of INBOX as ham, up to perClass each and maxTotal overall.
func (l *learner) bootstrap(ctx context.Context) (int, error) {
	users, err := l.svc.st.ListUsers(ctx)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, u := range users {
		for _, c := range []struct {
			role string
			spam bool
		}{{store.SpecialJunk, true}, {store.SpecialInbox, false}} {
			if total >= l.maxTotal {
				return total, nil
			}
			mb, err := l.svc.st.MailboxBySpecialUse(ctx, u.ID, c.role)
			if err != nil {
				continue
			}
			n, err := l.bootstrapMailbox(ctx, mb, c.spam, min(l.perClass, l.maxTotal-total))
			total += n
			if err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

func (l *learner) bootstrapMailbox(ctx context.Context, mb *store.Mailbox, spam bool, limit int) (int, error) {
	n := 0
	var after *store.Cursor
	for n < limit {
		msgs, err := l.svc.st.ListMessages(ctx, store.ListParams{MailboxID: mb.ID, Limit: 200, After: after})
		if err != nil || len(msgs) == 0 {
			return n, err
		}
		for _, m := range msgs {
			if n >= limit {
				break
			}
			if err := ctx.Err(); err != nil {
				return n, err
			}
			if m.Sealed || !spam && hasKeyword(m.Keywords, "$Junk") {
				continue // sealed: there is no session to read it with
			}
			h, body, err := l.load(ctx, m)
			if err != nil {
				continue
			}
			if spam && filedByFilter(h) && !hasKeyword(m.Keywords, "$Junk") {
				continue // the filter's own decision, not confirmed by the user
			}
			if _, err := l.svc.bayes.train(ctx, m.UserID, m.BlobID, hashTokens(tokenize(h, body, l.svc.hostname)), spam, true, trainSourceBoot); err != nil {
				return n, err
			}
			n++
		}
		last := msgs[len(msgs)-1]
		after = &store.Cursor{Date: last.InternalDate.UnixMilli(), ID: last.ID}
	}
	return n, nil
}

func hasKeyword(kw []string, k string) bool {
	for _, x := range kw {
		if strings.EqualFold(x, k) {
			return true
		}
	}
	return false
}
