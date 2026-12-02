package srs

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSRS(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	s := New([]byte("secret"))
	s.Now = func() time.Time { return now }

	fwd, err := s.Forward("Alice.Smith@Example.COM", "uplance.cloud")
	if err != nil || !strings.HasPrefix(fwd, "SRS0=") || !strings.HasSuffix(fwd, "=example.com=alice.smith@uplance.cloud") {
		t.Fatalf("forward: %q %v", fwd, err)
	}
	for _, addr := range []string{fwd, strings.ToUpper(fwd), strings.ToLower(fwd)} {
		if orig, err := s.Reverse(addr); err != nil || orig != "alice.smith@example.com" {
			t.Errorf("reverse %q: %q %v", addr, orig, err)
		}
	}

	for _, tc := range []struct {
		name string
		addr string
		want error
	}{
		{"tampered hash", "SRS0=aaaaaaaa" + fwd[len("SRS0=aaaaaaaa"):], ErrBadHash},
		{"tampered target", strings.Replace(fwd, "alice.smith", "mallory", 1), ErrBadHash},
		{"not srs", "bob@uplance.cloud", ErrNotSRS},
		{"truncated", "SRS0=abc=de@uplance.cloud", ErrMalformed},
		{"other secret", mustForward(t, New([]byte("other")), now), ErrBadHash},
	} {
		if _, err := s.Reverse(tc.addr); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}

	// Valid for 21 days, then refused; the day counter wraps at 1024.
	for _, tc := range []struct {
		after time.Duration
		want  error
	}{{20 * 24 * time.Hour, nil}, {22 * 24 * time.Hour, ErrExpired}, {1024 * 24 * time.Hour, nil}} {
		later := New([]byte("secret"))
		later.Now = func() time.Time { return now.Add(tc.after) }
		if _, err := later.Reverse(fwd); !errors.Is(err, tc.want) {
			t.Errorf("after %v: %v", tc.after, err)
		}
	}

	// Forwarding an SRS0 address of another forwarder gives SRS1, which
	// reverses to that forwarder's SRS0 address.
	other := New([]byte("theirs"))
	other.Now = s.Now
	theirs, _ := other.Forward("bob@origin.example", "fwd1.example")
	srs1, _ := s.Forward(theirs, "uplance.cloud")
	if !strings.HasPrefix(srs1, "SRS1=") {
		t.Fatalf("srs1: %q", srs1)
	}
	back, err := s.Reverse(srs1)
	if err != nil || !strings.EqualFold(back, theirs) {
		t.Fatalf("srs1 reverse: %q %v (want %q)", back, err, theirs)
	}
	if orig, err := other.Reverse(back); err != nil || orig != "bob@origin.example" {
		t.Errorf("chain end: %q %v", orig, err)
	}
	// Re-forwarding an SRS1 address keeps its first forwarder.
	again, _ := s.Forward(strings.Replace(srs1, "@uplance.cloud", "@fwd2.example", 1), "uplance.cloud")
	if back2, err := s.Reverse(again); err != nil || !strings.EqualFold(back2, theirs) {
		t.Errorf("srs1 re-forward: %q %q %v", again, back2, err)
	}

	if f, err := s.Forward("", "uplance.cloud"); f != "" || err != nil {
		t.Errorf("null sender: %q %v", f, err)
	}
	if f, _ := s.Forward(fwd, "uplance.cloud"); !strings.EqualFold(f, fwd) {
		t.Errorf("own srs address rewritten again: %q", f)
	}
	if _, err := s.Forward("nonsense", "uplance.cloud"); err == nil {
		t.Error("malformed sender accepted")
	}
	if !IsSRS("srs0=x") || !IsSRS("SRS1=x") || IsSRS("srs2=x") || IsSRS("alice") {
		t.Error("IsSRS")
	}
}

func mustForward(t *testing.T, s *SRS, now time.Time) string {
	s.Now = func() time.Time { return now }
	a, err := s.Forward("alice@example.com", "uplance.cloud")
	if err != nil {
		t.Fatal(err)
	}
	return a
}
