package auth

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// A new Tor circuit is free: per-client limits must still hold for all
// circuits together (at onionShare times the limit), and a circuit is never
// remembered as a known device.
func TestOnionCircuitsShareABucket(t *testing.T) {
	s := &Service{now: time.Now}
	l := Limit{Max: 2, Window: time.Minute}
	taken := 0
	for c := 1; c <= 3*onionShare; c++ {
		key := ClientKey(fmt.Sprintf("fc00:dead:beef:4dad::%x", c))
		if !IsOnionClient(key) {
			t.Fatalf("%q is no onion client key", key)
		}
		for range 2 {
			if _, ok := s.Take("test:check:"+key, l); ok {
				taken++
			}
		}
	}
	if taken != l.Max*onionShare {
		t.Fatalf("%d events over all circuits, want the shared cap %d", taken, l.Max*onionShare)
	}
	// Allow/Hit (packages that count after the fact) follow the same cap.
	ctx := context.Background()
	fresh := ClientKey("fc00:dead:beef:4dad::ffff")
	if ok, _ := s.Allow(ctx, "test:check:"+fresh, l); ok {
		t.Fatal("Allow passed a fresh circuit over the shared cap")
	}
	// Ordinary clients are not affected by the Tor bucket.
	if _, ok := s.Take("test:check:"+ClientKey("192.0.2.7"), l); !ok {
		t.Fatal("an ordinary client hit the Tor cap")
	}
	if IsOnionClient(ClientKey("2001:db8::1")) || IsOnionClient(ClientKey("192.0.2.7")) {
		t.Fatal("an ordinary address taken for a circuit")
	}
}

func TestOnionSharedBucketName(t *testing.T) {
	for in, want := range map[string]string{
		"auth:pair:onion/fc00:dead:beef:4dad::2a/|alice@example.org": "auth:pair:onion/*/|alice@example.org",
		"auth:client:onion/fc00:dead:beef:4dad::2a/":                 "auth:client:onion/*/",
	} {
		got, l, ok := onionShared(in, Limit{Max: 3, Window: time.Minute})
		if !ok || got != want || l.Max != 3*onionShare {
			t.Errorf("onionShared(%q) = %q, %d, %v; want %q", in, got, l.Max, ok, want)
		}
	}
	for _, in := range []string{"auth:client:192.0.2.1", "auth:client:onion/*/", "auth:account:7"} {
		if _, _, ok := onionShared(in, Limit{Max: 1, Window: time.Minute}); ok {
			t.Errorf("onionShared(%q) took it for a circuit", in)
		}
	}
}
