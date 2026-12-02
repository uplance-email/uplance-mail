package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"uplancemail/internal/auth"
)

// Server push
//
// GET /api/events is the one push channel of the web client: a Server-Sent
// Events stream of everything the event bus publishes for the signed-in user.
// Each bus event becomes
//
//	event: <events.Type>            e.g. message.added
//	data: <events.Event as JSON>    {"type":"message.added","mailboxId":3,"messageId":17,...}
//
// plus two events generated here:
//
//	event: ready     sent once when the stream is established
//	event: resync    events were dropped (slow client): reload lists from the API
//
// Events are notifications, not payloads; the client re-fetches what it
// shows. A feature that wants to push something to a user publishes its own
// event type ("<module>.<what>", optional Data) on app.App.Bus — it does not
// need an endpoint of its own. For any other kind of stream use EventStream.

// EventStream writes Server-Sent Events to one client.
type EventStream struct {
	w  http.ResponseWriter
	rc *http.ResponseController
}

// NewEventStream switches the response to text/event-stream. After it
// returns nil the handler must not write a normal response any more (return
// nil from the HandlerFunc when the stream ends).
func NewEventStream(w http.ResponseWriter) (*EventStream, error) {
	es := &EventStream{w: w, rc: http.NewResponseController(w)}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no") // ask reverse proxies not to buffer
	// The HTTP server's read/write timeouts are sized for ordinary requests;
	// a stream lives for hours. Writers that cannot change deadlines (tests)
	// report ErrNotSupported, which is fine.
	_ = es.rc.SetReadDeadline(time.Time{})
	_ = es.rc.SetWriteDeadline(time.Time{})
	w.WriteHeader(http.StatusOK)
	if err := es.rc.Flush(); err != nil {
		return nil, fmt.Errorf("httpapi: streaming unsupported: %w", err)
	}
	return es, nil
}

// Send writes one event; data is JSON-encoded.
func (es *EventStream) Send(event string, data any) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	event = strings.NewReplacer("\r", "", "\n", "").Replace(event)
	if _, err := fmt.Fprintf(es.w, "event: %s\ndata: %s\n\n", event, b); err != nil {
		return err
	}
	return es.rc.Flush()
}

// Ping writes a comment line, which keeps idle connections open through
// proxies without waking the client.
func (es *EventStream) Ping() error {
	if _, err := fmt.Fprint(es.w, ": ping\n\n"); err != nil {
		return err
	}
	return es.rc.Flush()
}

const (
	ssePingInterval    = 25 * time.Second
	sseSessionRecheck  = 2 * time.Minute
	sseSubscriptionBuf = 256
	// MaxStreamsPerUser bounds concurrent /api/events streams of one user
	// (each holds a connection, a goroutine and a bus subscription). A new
	// stream beyond it replaces the oldest one instead of being refused:
	// after reloads and sign-ins the old streams are mostly dead connections
	// the server has not noticed yet (it does at the next ping).
	MaxStreamsPerUser = 10
	// sseReplacedRetry is the reconnect delay (ms) a replaced stream asks
	// its EventSource for, so that more live tabs than the cap do not take
	// turns replacing each other every second.
	sseReplacedRetry = 60000
)

// eventStreamSlot is one open stream; replaced is closed when a newer stream
// of the same user takes its place.
type eventStreamSlot struct {
	session  string
	replaced chan struct{}
}

// acquireStream registers an event stream of a user. When the user already
// has MaxStreamsPerUser streams, the oldest one of the same session (else the
// oldest one of the user) is told to end.
func (s *Server) acquireStream(userID int64, session string) (slot *eventStreamSlot, release func()) {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	slot = &eventStreamSlot{session: session, replaced: make(chan struct{})}
	list := s.streams[userID]
	for len(list) >= MaxStreamsPerUser {
		victim := 0
		for i, o := range list {
			if o.session == session {
				victim = i
				break
			}
		}
		close(list[victim].replaced)
		list = append(list[:victim:victim], list[victim+1:]...)
	}
	s.streams[userID] = append(list, slot)
	return slot, func() {
		s.streamsMu.Lock()
		defer s.streamsMu.Unlock()
		list := s.streams[userID]
		for i, o := range list {
			if o == slot {
				list = append(list[:i:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(s.streams, userID)
		} else {
			s.streams[userID] = list
		}
	}
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) error {
	if s.bus == nil {
		return &Error{Status: http.StatusServiceUnavailable, Code: "unavailable", Message: "Event stream is not available"}
	}
	ctx := r.Context()
	u := UserFrom(ctx)
	sessionID := ""
	if ss := SessionFrom(ctx); ss != nil {
		sessionID = ss.ID
	}
	slot, release := s.acquireStream(u.ID, sessionID)
	defer release()
	// Subscribe before answering, so nothing published after "ready" is missed.
	sub := s.bus.Subscribe(u.ID, sseSubscriptionBuf)
	defer sub.Close()
	es, err := NewEventStream(w)
	if err != nil {
		return err
	}
	if err := es.Send("ready", struct{}{}); err != nil {
		return nil
	}
	ping := time.NewTicker(ssePingInterval)
	defer ping.Stop()
	recheck := time.NewTicker(sseSessionRecheck)
	defer recheck.Stop()
	token := s.SessionToken(r)
	for {
		select {
		case <-ctx.Done(): // client went away
			return nil
		case <-s.closing: // server is shutting down; the client reconnects
			return nil
		case <-slot.replaced: // a newer stream of the user took this one's place
			_, _ = fmt.Fprintf(w, "retry: %d\n\n", sseReplacedRetry)
			_ = es.Send("replaced", struct{}{})
			return nil
		case ev, ok := <-sub.C:
			if !ok {
				return nil
			}
			if sub.Overflowed() {
				if es.Send("resync", struct{}{}) != nil {
					return nil
				}
			}
			if es.Send(string(ev.Type), ev) != nil {
				return nil
			}
		case <-ping.C:
			if es.Ping() != nil {
				return nil
			}
		case <-recheck.C:
			// A stream must not outlive its session (logout, password change,
			// suspension), nor go on once the account must change its password.
			u, _, err := s.auth.Session(ctx, token)
			if err != nil {
				if errors.Is(err, auth.ErrNoSession) {
					_ = es.Send("unauthorized", struct{}{})
				}
				return nil
			}
			if u.PasswordChangeRequired() {
				return nil
			}
		}
	}
}
