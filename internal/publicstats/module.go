// Package publicstats serves the few server numbers the public homepage
// shows in its live panel. Nothing in it is per user: no user or message
// counts, no addresses, only whether the server is fine, which release it
// runs, how long it has been up, whether the host runs from RAM, and the
// data volume's fill level rounded to whole gigabytes.
//
// Routes:
//
//	GET /api/public/stats   {status, version, uptimeSeconds, ramOnly, storage:{usedBytes, totalBytes}}
//
// No session needed. Each client (IPv4 address or IPv6 /64, in memory only)
// may ask 30 times a minute; the answer is computed at most once a minute
// and served from memory in between.
package publicstats

import (
	"context"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/auth"
	"uplancemail/internal/diskspace"
	"uplancemail/internal/httpapi"
)

// EnvHostRAMOnly is the same switch as internal/legal's: "1" = the host
// runs from memory only, with the data on an encrypted volume.
const EnvHostRAMOnly = "UPLANCEMAIL_HOST_RAM_ONLY"

// CacheTTL is how long one computed answer is served.
const CacheTTL = 60 * time.Second

// limit is the per-client request budget.
var limit = auth.Limit{Max: 30, Window: time.Minute}

const gb = 1_000_000_000

// Stats is the JSON answer (web/src/features/home/stats.ts).
type Stats struct {
	Status        string  `json:"status"` // "ok" | "degraded"
	Version       string  `json:"version"`
	UptimeSeconds int64   `json:"uptimeSeconds"`
	RAMOnly       bool    `json:"ramOnly"`
	Storage       Storage `json:"storage"`
}

// Storage is the data volume, both values rounded to whole GB (0 = unknown).
type Storage struct {
	UsedBytes  int64 `json:"usedBytes"`
	TotalBytes int64 `json:"totalBytes"`
}

func init() {
	app.Register(app.Module{
		Name: "publicstats",
		Init: func(a *app.App) error {
			s := &service{a: a, started: time.Now(), now: time.Now, disk: diskspace.Free}
			a.API.Public("GET /api/public/stats", s.get)
			return nil
		},
	})
}

type service struct {
	a       *app.App
	started time.Time
	now     func() time.Time
	disk    func(dir string) (free, total int64, err error)

	mu      sync.Mutex
	cached  Stats
	expires time.Time
}

func (s *service) get(w http.ResponseWriter, r *http.Request) error {
	if _, ok := s.a.Auth.Take("publicstats:"+auth.ClientKey(s.a.API.ClientIP(r)), limit); !ok {
		return &auth.RateLimitedError{RetryAfter: limit.Window}
	}
	st := s.stats(r.Context())
	w.Header().Set("Cache-Control", "public, max-age=60")
	httpapi.JSON(w, http.StatusOK, st)
	return nil
}

// stats returns the cached answer, recomputing it once CacheTTL has passed.
// The uptime is always current.
func (s *service) stats(ctx context.Context) Stats {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.After(s.expires) {
		s.cached = s.compute(ctx)
		s.expires = now.Add(CacheTTL)
	}
	out := s.cached
	out.UptimeSeconds = int64(now.Sub(s.started) / time.Second)
	return out
}

func (s *service) compute(ctx context.Context) Stats {
	st := Stats{
		Status:  "ok",
		Version: app.Version(),
		RAMOnly: strings.TrimSpace(s.a.Cfg.Getenv(EnvHostRAMOnly)) == "1",
	}
	// The database answers (a cheap settings read).
	pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	_, _, err := s.a.Store.GetSetting(pctx, "publicstats.ping")
	cancel()
	if err != nil {
		st.Status = "degraded"
	}
	if free, total, err := s.disk(s.a.Cfg.DataDir); err == nil && total > 0 {
		st.Storage = Storage{UsedBytes: roundGB(total - free), TotalBytes: roundGB(total)}
		if free*100 < total*3 { // under 3 % left
			st.Status = "degraded"
		}
	}
	return st
}

// roundGB rounds to the nearest whole GB (10^9 bytes).
func roundGB(n int64) int64 {
	if n <= 0 {
		return 0
	}
	return int64(math.Round(float64(n)/gb)) * gb
}
