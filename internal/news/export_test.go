package news

import (
	"context"
	"log/slog"
	"net/http"
	"time"
)

// SetTestHooks routes every channel call through rt, logs to h and makes
// retries quick; the returned func restores the defaults.
func SetTestHooks(rt http.RoundTripper, h slog.Handler) func() {
	testTransport, testLog, retryDelay, fanDelay = rt, h, time.Millisecond, 0
	return func() {
		testTransport, testLog, retryDelay, fanDelay, versionOf = nil, nil, time.Second, 40*time.Millisecond, origVersion
	}
}

var origVersion = versionOf

// SetVersion makes the next server think it runs version v.
func SetVersion(v string) { versionOf = func() string { return v } }

// SetProbe replaces the automatic checks with one named check.
func SetProbe(name string, services []string, run func(context.Context) error) {
	cur.st.mu.Lock()
	defer cur.st.mu.Unlock()
	cur.st.probes = []probe{{name: name, services: services, run: run}}
}

// Tick runs the checks once as if it were now.
func Tick(now time.Time) { cur.tick(context.Background(), now) }

// WaitBackground waits for subscriber fan-outs and owner messages.
func WaitBackground() { cur.bot.wg.Wait() }

// UseRealProbe keeps only the production check with this name.
func UseRealProbe(name string) {
	cur.st.mu.Lock()
	defer cur.st.mu.Unlock()
	for _, p := range cur.defaultProbes() {
		if p.name == name {
			cur.st.probes = []probe{p}
		}
	}
}

// RunRealProbe runs the production check with this name once.
func RunRealProbe(name string) error {
	for _, p := range cur.defaultProbes() {
		if p.name == name {
			return p.run(context.Background())
		}
	}
	return nil
}

// NeedsOwner reports whether the production check waits for the owner.
func NeedsOwner(name string) bool {
	for _, p := range cur.defaultProbes() {
		if p.name == name {
			return p.confirm
		}
	}
	return false
}

// SetOwnerProbe is SetProbe for a check a user could drive (confirm).
func SetOwnerProbe(name string, services []string, run func(context.Context) error) {
	cur.st.mu.Lock()
	defer cur.st.mu.Unlock()
	cur.st.probes = []probe{{name: name, services: services, run: run, confirm: true}}
}

// WebProbe is webProbe.
func WebProbe(target, host string, redirectOK bool) error {
	return webProbe(context.Background(), target, host, redirectOK)
}

// FetchUptime asks the external monitor once (the loop does not run offline).
func FetchUptime() { cur.fetchUptime(context.Background()) }

// AgeUptime makes the last external answer look d older (the cached public
// answer stays: the next fetch must notice).
func AgeUptime(d time.Duration) {
	cur.up.mu.Lock()
	defer cur.up.mu.Unlock()
	if cur.up.last != nil {
		cur.up.last.CheckedAt = cur.up.last.CheckedAt.Add(-d)
	}
}
