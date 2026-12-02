// Package events is the in-process change-notification bus.
//
// The store publishes an Event after every committed mailbox mutation.
// Consumers (IMAP IDLE, web SSE/push, the queue) subscribe per user. Delivery
// is best-effort and never blocks the publisher: a subscriber that falls
// behind loses events and gets Subscription.Overflowed() == true, in which
// case it must resync from the store (MODSEQ makes that cheap).
package events

import (
	"sync"
	"sync/atomic"
)

// Type identifies what changed. Values are stable strings so they can be
// forwarded verbatim to web clients (GET /api/events). The types below are
// published by the store; feature packages may publish their own, named
// "<module>.<what>" (e.g. "outbound.failed"), with Bus.Publish.
type Type string

const (
	MessageAdded    Type = "message.added"    // new row in a mailbox (delivery, APPEND, COPY/MOVE target)
	MessageUpdated  Type = "message.updated"  // flags/keywords changed
	MessageExpunged Type = "message.expunged" // row removed (EXPUNGE, MOVE source, permanent delete)
	MailboxCreated  Type = "mailbox.created"
	MailboxRenamed  Type = "mailbox.renamed"
	MailboxDeleted  Type = "mailbox.deleted"
)

// Event describes one committed change. It is a notification, not a payload:
// consumers re-read the store using the identifiers.
type Event struct {
	Type      Type   `json:"type"`
	UserID    int64  `json:"-"`
	MailboxID int64  `json:"mailboxId,omitempty"`
	MessageID int64  `json:"messageId,omitempty"` // messages.id (0 for mailbox events)
	UID       uint32 `json:"uid,omitempty"`
	ModSeq    uint64 `json:"modseq,omitempty"` // mailbox HIGHESTMODSEQ after the change
	ThreadID  int64  `json:"threadId,omitempty"`
	// Data is an optional small JSON-encodable payload for feature-defined
	// event types. Store events never set it.
	Data any `json:"data,omitempty"`
}

// Publisher is the write side of the bus (what the store needs).
type Publisher interface {
	Publish(evs ...Event)
}

// Bus fans events out to subscribers. The zero value is not usable; call New.
type Bus struct {
	mu     sync.RWMutex
	byUser map[int64]map[*Subscription]struct{}
	all    map[*Subscription]struct{}
}

func New() *Bus {
	return &Bus{
		byUser: make(map[int64]map[*Subscription]struct{}),
		all:    make(map[*Subscription]struct{}),
	}
}

// Subscription receives events on C until Close is called.
type Subscription struct {
	C <-chan Event

	bus      *Bus
	userID   int64 // 0 = all users
	ch       chan Event
	overflow atomic.Bool
	closed   bool // guarded by bus.mu
}

// Subscribe returns a subscription for one user's events. buffer is the
// channel capacity (<= 0 selects the default of 64).
func (b *Bus) Subscribe(userID int64, buffer int) *Subscription {
	s := b.newSub(userID, buffer)
	b.mu.Lock()
	m := b.byUser[userID]
	if m == nil {
		m = make(map[*Subscription]struct{})
		b.byUser[userID] = m
	}
	m[s] = struct{}{}
	b.mu.Unlock()
	return s
}

// SubscribeAll returns a subscription for every user's events.
func (b *Bus) SubscribeAll(buffer int) *Subscription {
	s := b.newSub(0, buffer)
	b.mu.Lock()
	b.all[s] = struct{}{}
	b.mu.Unlock()
	return s
}

func (b *Bus) newSub(userID int64, buffer int) *Subscription {
	if buffer <= 0 {
		buffer = 64
	}
	ch := make(chan Event, buffer)
	return &Subscription{C: ch, bus: b, userID: userID, ch: ch}
}

// Publish delivers events to all matching subscribers without blocking.
func (b *Bus) Publish(evs ...Event) {
	if len(evs) == 0 {
		return
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, ev := range evs {
		for s := range b.byUser[ev.UserID] {
			s.offer(ev)
		}
		for s := range b.all {
			s.offer(ev)
		}
	}
}

func (s *Subscription) offer(ev Event) {
	select {
	case s.ch <- ev:
	default:
		s.overflow.Store(true)
	}
}

// Overflowed reports whether events were dropped since the last call and
// resets the marker. When true the consumer must resync from the store.
func (s *Subscription) Overflowed() bool {
	return s.overflow.Swap(false)
}

// Close unregisters the subscription and closes C. Safe to call repeatedly.
func (s *Subscription) Close() {
	b := s.bus
	b.mu.Lock()
	defer b.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if s.userID == 0 {
		delete(b.all, s)
	} else if m := b.byUser[s.userID]; m != nil {
		delete(m, s)
		if len(m) == 0 {
			delete(b.byUser, s.userID)
		}
	}
	close(s.ch)
}
