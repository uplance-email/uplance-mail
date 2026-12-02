package securemsg

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"sync"
	"time"

	"uplancemail/internal/httpapi"
)

var errNoRows = sql.ErrNoRows

// decodeLarge is httpapi.Decode with a larger body limit (bodies carry a
// whole message).
func decodeLarge(w http.ResponseWriter, r *http.Request, v any, limit int64) error {
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt != "application/json" {
		return &httpapi.Error{Status: http.StatusUnsupportedMediaType, Code: "unsupported_media_type", Message: "Content-Type must be application/json"}
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return &httpapi.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large", Message: "Message too large"}
		}
		return httpapi.BadRequest("bad_json", "Malformed JSON body")
	}
	if _, err := dec.Token(); err != io.EOF {
		return httpapi.BadRequest("bad_json", "Unexpected data after JSON body")
	}
	return nil
}

// rateWindow counts events per key in fixed windows, in memory only (no
// client addresses: the keys are link ids).
type rateWindow struct {
	limit  int
	window time.Duration

	mu      sync.Mutex
	buckets map[string]*rateBucket
	pruned  time.Time
}

type rateBucket struct {
	count int
	reset time.Time
}

func newRateWindow(limit int, window time.Duration) *rateWindow {
	return &rateWindow{limit: limit, window: window, buckets: map[string]*rateBucket{}}
}

// allow counts one event for key; 0 if allowed, else the time until the
// window resets.
func (rw *rateWindow) allow(key string, now time.Time) time.Duration {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if now.Sub(rw.pruned) > rw.window {
		for k, b := range rw.buckets {
			if !now.Before(b.reset) {
				delete(rw.buckets, k)
			}
		}
		rw.pruned = now
	}
	b := rw.buckets[key]
	if b == nil || !now.Before(b.reset) {
		b = &rateBucket{reset: now.Add(rw.window)}
		rw.buckets[key] = b
	}
	if b.count >= rw.limit {
		return b.reset.Sub(now)
	}
	b.count++
	return 0
}
