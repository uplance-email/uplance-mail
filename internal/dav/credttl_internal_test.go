package dav

import (
	"testing"
	"time"
)

// An unlocked keyring may stay in memory at most two minutes after the last
// request (privacy policy, whitepaper): TTL plus one sweep interval.
func TestCredCacheLifetime(t *testing.T) {
	if credTTL+credSweep > 2*time.Minute {
		t.Fatalf("credTTL %v + sweep %v exceed two minutes", credTTL, credSweep)
	}
	c := newCredCache(credTTL)
	now := time.Now()
	c.put(credKey("ann@x.test", "pw"), credEntry{userID: 1}, now)
	c.sweep(now.Add(credTTL - time.Second))
	if len(c.m) != 1 {
		t.Fatal("swept before the TTL")
	}
	c.sweep(now.Add(credTTL + time.Second))
	if len(c.m) != 0 {
		t.Fatal("an expired login (and its keyring) survived the sweep")
	}
}
