package auth

import (
	"strconv"
	"testing"
	"time"
)

// With the ghost pool full of held buckets, an unknown login lands in a
// shared bucket. A flood of other unknown logins in that bucket makes it
// forget events; the unknown login must still never back off less than a
// real account with the same failures (no existence oracle).
func TestSharedGhostFloodNeverBacksOffLess(t *testing.T) {
	var ml memLimiter
	now := time.Now()
	l := Limit{Max: 200, Window: time.Hour}
	for i := 0; i < memMaxGhosts; i++ {
		if _, err := ml.reserve(now, []check{{ghostBucket("filler" + strconv.Itoa(i) + "@x.test"), l, true}}); err != nil {
			t.Fatal(err)
		}
	}
	x := ghostBucket("unknown-target@x.test")
	shared, _ := sharedGhost(x)
	// Flood logins that fall in the same shared bucket (a real attacker
	// floods all of them, not knowing which one).
	var flood []string
	for i := 0; len(flood) < 600; i++ {
		g := ghostBucket("flood" + strconv.Itoa(i) + "@x.test")
		if s, _ := sharedGhost(g); s == shared {
			flood = append(flood, g)
		}
	}
	probe := func(bucket string, withFlood bool) int {
		ok := 0
		at := now.Add(time.Minute)
		for i := 0; i < 100; i++ {
			at = at.Add(10 * time.Millisecond)
			if _, err := ml.reserve(at, []check{{bucket, l, true}}); err == nil {
				ok++
			}
			if withFlood {
				for _, f := range flood {
					ml.reserve(at, []check{{f, l, true}})
				}
			}
		}
		return ok
	}
	account := probe(accountBucket(4242), false)
	quiet := probe(x, false)
	if quiet != account {
		t.Fatalf("no flood: unknown login %d accepted, account %d: want equal", quiet, account)
	}
	var x3 string
	for i := 0; ; i++ {
		g := ghostBucket("other-unknown" + strconv.Itoa(i) + "@x.test")
		if s, _ := sharedGhost(g); s == shared {
			x3 = g
			break
		}
	}
	if flooded := probe(x3, true); flooded > account {
		t.Fatalf("flooded shared bucket: unknown login %d of 100 accepted, account %d: it backs off less", flooded, account)
	}
	// Memory stays bounded: the shared bucket keeps at most memSharedKeep.
	if n := len(ml.buckets[shared].evs); n > memSharedKeep {
		t.Fatalf("shared bucket holds %d events, cap %d", n, memSharedKeep)
	}
}
