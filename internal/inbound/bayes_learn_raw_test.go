package inbound

import (
	"sync/atomic"
	"testing"
	"time"

	"uplancemail/internal/events"
	"uplancemail/internal/store"
)

// rawTrain stands in for webmail.TrainRaw.
type rawTrain struct {
	m        *store.Message
	raw      []byte
	spam     bool
	released atomic.Int32
}

func (r *rawTrain) TrainRaw() (*store.Message, []byte, bool) { return r.m, r.raw, r.spam }
func (r *rawTrain) Release()                                 { r.released.Add(1) }

func waitReleased(t *testing.T, r *rawTrain) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for r.released.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("raw training copy never released")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := r.released.Load(); n != 1 {
		t.Fatalf("released %d times", n)
	}
}

// The browser's decrypted copy of a sealed message trains the user's model
// (webmail POST /api/mail/messages/{id}/train), never the global one: the
// server cannot tell whether the text is the message's.
func TestBayesTrainRawFromBrowser(t *testing.T) {
	e := startBayes(t, nil)
	m := e.appendTo(t, store.SpecialJunk, spamText(3))
	before, g0 := e.counts(t, e.alice.ID), e.counts(t, globalModel)
	first := &rawTrain{m: m, raw: []byte(spamText(3)), spam: true}
	e.App.Bus.Publish(events.Event{Type: eventTrainRaw, UserID: e.alice.ID, Data: first})
	e.waitCounts(t, e.alice.ID, modelCounts{Spam: before.Spam + 1, Ham: before.Ham})
	waitReleased(t, first) // the web module's memory budget gets the bytes back
	if c := e.counts(t, globalModel); c != g0 {
		t.Fatalf("browser text reached the global model: %+v, was %+v", c, g0)
	}
	var src string
	var global int
	e.App.Store.Reader().QueryRow(`SELECT source, global FROM inbound_bayes_trained WHERE user_id = ? AND blob_id = ?`,
		e.alice.ID, m.BlobID).Scan(&src, &global)
	if src != trainSourceBrowser || global != 0 {
		t.Fatalf("trained row source=%q global=%d", src, global)
	}

	// A message of another user is not trained for this one.
	other := &rawTrain{m: m, raw: []byte(spamText(4)), spam: true}
	e.App.Bus.Publish(events.Event{Type: eventTrainRaw, UserID: e.alice.ID + 1000, Data: other})
	e.waitCounts(t, e.alice.ID, modelCounts{Spam: before.Spam + 1, Ham: before.Ham})
	waitReleased(t, other) // refused copies are given back too
}
