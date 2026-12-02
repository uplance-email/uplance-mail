package inbound

import (
	"context"
	"sort"
	"sync"
	"time"

	"uplancemail/internal/store"
)

// Counter names.
const (
	statAccepted = "accepted" // passed every check into INBOX
	statJunked   = "junked"   // passed, filed into Junk
	statRejected = "rejected" // refused by an inbound check (5xx)
	statDeferred = "deferred" // temporarily refused by an inbound check (4xx: greylisting, limits)
	statVirus    = "virus"    // subset of rejected: malware found
)

// stats keeps per-day counters in memory and adds them to inbound_stats
// once a minute, so counting never costs a store write on the SMTP path.
type stats struct {
	st  *store.Store
	now func() time.Time

	mu      sync.Mutex
	pending map[string]map[string]int64 // day -> metric -> n
}

func newStats(st *store.Store, now func() time.Time) *stats {
	return &stats{st: st, now: now, pending: map[string]map[string]int64{}}
}

func dayOf(t time.Time) string { return t.UTC().Format(time.DateOnly) }

func (s *stats) inc(metric string) {
	day := dayOf(s.now())
	s.mu.Lock()
	m := s.pending[day]
	if m == nil {
		m = map[string]int64{}
		s.pending[day] = m
	}
	m[metric]++
	s.mu.Unlock()
}

func (s *stats) flush(ctx context.Context) error {
	s.mu.Lock()
	p := s.pending
	s.pending = map[string]map[string]int64{}
	s.mu.Unlock()
	if len(p) == 0 {
		return nil
	}
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		for day, m := range p {
			for metric, n := range m {
				if _, err := tx.ExecContext(ctx, `INSERT INTO inbound_stats (day, metric, n) VALUES (?, ?, ?)
					ON CONFLICT (day, metric) DO UPDATE SET n = n + excluded.n`, day, metric, n); err != nil {
					return err
				}
			}
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM inbound_stats WHERE day < ?`, dayOf(s.now().AddDate(0, 0, -400)))
		return err
	})
	if err != nil { // put them back; try again next time
		s.mu.Lock()
		for day, m := range p {
			if s.pending[day] == nil {
				s.pending[day] = map[string]int64{}
			}
			for k, n := range m {
				s.pending[day][k] += n
			}
		}
		s.mu.Unlock()
	}
	return err
}

// DayStats is one day of counters.
type DayStats struct {
	Day      string `json:"day"`
	Accepted int64  `json:"accepted"`
	Junked   int64  `json:"junked"`
	Rejected int64  `json:"rejected"`
	Deferred int64  `json:"deferred"`
	Virus    int64  `json:"virus"`
}

func (d *DayStats) add(metric string, n int64) {
	switch metric {
	case statAccepted:
		d.Accepted += n
	case statJunked:
		d.Junked += n
	case statRejected:
		d.Rejected += n
	case statDeferred:
		d.Deferred += n
	case statVirus:
		d.Virus += n
	}
}

// days returns the last n days (newest first), including unflushed counts.
// Days without traffic are included with zeros.
func (s *stats) days(ctx context.Context, n int) ([]DayStats, error) {
	today := s.now().UTC()
	byDay := map[string]*DayStats{}
	var order []string
	for i := 0; i < n; i++ {
		d := dayOf(today.AddDate(0, 0, -i))
		byDay[d] = &DayStats{Day: d}
		order = append(order, d)
	}
	since := order[len(order)-1]
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT day, metric, n FROM inbound_stats WHERE day >= ?`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var day, metric string
		var v int64
		if err := rows.Scan(&day, &metric, &v); err != nil {
			return nil, err
		}
		if d := byDay[day]; d != nil {
			d.add(metric, v)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	for day, m := range s.pending {
		if d := byDay[day]; d != nil {
			for k, v := range m {
				d.add(k, v)
			}
		}
	}
	s.mu.Unlock()
	sort.Sort(sort.Reverse(sort.StringSlice(order)))
	out := make([]DayStats, 0, len(order))
	for _, d := range order {
		out = append(out, *byDay[d])
	}
	return out, nil
}
