package publicstats

import (
	"context"
	"testing"
	"time"
)

func TestRoundGB(t *testing.T) {
	for _, c := range []struct{ in, want int64 }{
		{0, 0}, {-5, 0}, {400_000_000, 0}, {600_000_000, gb}, {49_700_000_000, 50 * gb},
	} {
		if got := roundGB(c.in); got != c.want {
			t.Errorf("roundGB(%d) = %d, want %d", c.in, got, c.want)
		}
	}
}

// The disk is read at most once per CacheTTL; the uptime keeps counting.
func TestCached(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	reads := 0
	s := &service{started: now, now: func() time.Time { return now },
		disk: func(string) (int64, int64, error) { reads++; return 0, 0, nil }}
	s.cached, s.expires = Stats{Status: "ok"}, now.Add(CacheTTL) // as if just computed
	now = now.Add(30 * time.Second)
	if st := s.stats(context.Background()); st.UptimeSeconds != 30 || st.Status != "ok" {
		t.Fatalf("cached answer: %+v", st)
	}
	if reads != 0 {
		t.Fatalf("disk read %d times within the TTL", reads)
	}
}
