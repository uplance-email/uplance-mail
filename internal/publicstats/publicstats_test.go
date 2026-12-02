package publicstats_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/publicstats"
)

func TestAnonymousStats(t *testing.T) {
	env := apptest.Start(t, apptest.WithEnv(publicstats.EnvHostRAMOnly, "1"))
	var st publicstats.Stats
	if code := env.Client().Get("/api/public/stats", &st); code != http.StatusOK {
		t.Fatalf("GET: %d", code)
	}
	if st.Status != "ok" || st.Version == "" || !st.RAMOnly || st.UptimeSeconds < 0 {
		t.Fatalf("unexpected answer: %+v", st)
	}
	if st.Storage.TotalBytes%1_000_000_000 != 0 || st.Storage.UsedBytes%1_000_000_000 != 0 {
		t.Fatalf("storage not rounded to whole GB: %+v", st.Storage)
	}
	if st.Storage.UsedBytes > st.Storage.TotalBytes {
		t.Fatalf("used > total: %+v", st.Storage)
	}
}

// Only the documented fields: nothing per user, no counts.
func TestOnlyDocumentedFields(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("uplance.test")
	env.User("user@uplance.test", "correct horse battery staple")
	var raw map[string]json.RawMessage
	if code := env.Client().Get("/api/public/stats", &raw); code != http.StatusOK {
		t.Fatalf("GET: %d", code)
	}
	want := map[string]bool{"status": true, "version": true, "uptimeSeconds": true, "ramOnly": true, "storage": true}
	for k := range raw {
		if !want[k] {
			t.Errorf("unexpected field %q", k)
		}
	}
	if len(raw) != len(want) {
		t.Errorf("fields: %v", raw)
	}
	var ramOnly bool
	if err := json.Unmarshal(raw["ramOnly"], &ramOnly); err != nil || ramOnly {
		t.Errorf("ramOnly without the env should be false: %s", raw["ramOnly"])
	}
}

func TestRateLimited(t *testing.T) {
	env := apptest.Start(t)
	c := env.Client()
	limited := false
	for range 40 {
		if c.Get("/api/public/stats", nil) == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("40 requests in a row were never rate limited")
	}
}
