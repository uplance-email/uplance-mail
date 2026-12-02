package diagnostics

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The fetcher for user-controlled URLs refuses loopback (audit M3): a
// domain must not make the server probe its own or internal ports. The
// admin-only getter for the server's own checks keeps reaching it.
func TestLiveNetPublicGetRefusesLoopback(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	n := liveNet("127.0.0.1:53")
	if _, err := n.PublicGet(context.Background(), srv.URL+"/.well-known/mta-sts.txt"); err == nil {
		t.Fatal("PublicGet reached a loopback listener")
	} else if strings.Contains(err.Error(), "certificate") {
		t.Fatalf("PublicGet got as far as the TLS handshake: %v", err)
	}
	for _, u := range []string{"https://127.0.0.1:1/x", "https://[::1]:1/x", "https://10.0.0.1:1/x", "https://169.254.169.254/latest"} {
		if _, err := n.PublicGet(context.Background(), u); err == nil || strings.Contains(err.Error(), "connection refused") ||
			strings.Contains(err.Error(), "actively refused") || strings.Contains(err.Error(), "timeout") {
			t.Errorf("PublicGet(%s) was dialed: %v", u, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("loopback server hit %d times", hits.Load())
	}
	// The server self-tests (admin only) still reach the own host.
	if _, err := n.Get(context.Background(), srv.URL+"/"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("Get of the own host: %v", err)
	}
}

// The MTA-STS policy of a domain is fetched through PublicGet, and an
// error stored in the report names no address.
func TestDomainMTASTSUsesPublicGet(t *testing.T) {
	s := start(t)
	d := goodZone(t, s, "ssrf.example")
	s.refreshNet()
	s.svc.net.PublicGet = func(context.Context, string) (*HTTPResult, error) {
		return nil, errors.New("dial tcp 127.0.0.1:443: address 10.1.2.3 not allowed")
	}
	c := wantStatus(t, s.svc.CheckDomain(context.Background(), d.Name, d), "mta-sts", Fail)
	if !strings.Contains(c.Summary, "cannot be fetched") || strings.Contains(c.Summary, "127.0.0.1") || strings.Contains(c.Summary, "10.1.2.3") {
		t.Fatalf("summary: %q", c.Summary)
	}
}
