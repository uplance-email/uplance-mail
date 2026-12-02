package acme

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
)

// With native HTTPS the plain HTTP listener still answers HTTP-01
// challenges, redirects the rest, and HTTPS serves the provider's
// certificate (here the stand-in, before the first issuance).
func TestNativeHTTPSChallenge(t *testing.T) {
	e := apptest.Start(t, apptest.WithConfig(func(c *config.Config) {
		c.TLSMode = "acme"
		c.Hostname = "mail.example.com"
	}), apptest.WithEnv(envDomains, "mail.example.org"), apptest.WithEnv(app.EnvHTTPSAddr, "127.0.0.1:0"))
	p := e.App.TLS.(*Provider)
	_ = p.Present("mail.example.com", "tok-9", "tok-9.thumb")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(url, host string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", url, nil)
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	if resp, body := get(e.URL+"/.well-known/acme-challenge/tok-9", "mail.example.com"); resp.StatusCode != 200 || body != "tok-9.thumb" {
		t.Errorf("challenge over plain HTTP: %d %q", resp.StatusCode, body)
	}
	if resp, _ := get(e.URL+"/.well-known/acme-challenge/unknown", "mail.example.com"); resp.StatusCode != 404 {
		t.Errorf("unknown token: %d", resp.StatusCode)
	}
	if resp, _ := get(e.URL+"/", "mail.example.org"); resp.StatusCode != 301 || !strings.HasPrefix(resp.Header.Get("Location"), "https://mail.example.org:") {
		t.Errorf("redirect: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	conn, err := tls.Dial("tcp", e.App.HTTPSAddr(), &tls.Config{InsecureSkipVerify: true, ServerName: "mail.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := conn.ConnectionState().PeerCertificates[0].DNSNames; fmt.Sprint(got) != "[mail.example.com mail.example.org]" {
		t.Errorf("HTTPS certificate names %v", got)
	}
}

// HTTP-01 with native HTTPS needs the plain listener; DNS-01 does not.
func TestNativeHTTPSNeedsHTTPForHTTP01(t *testing.T) {
	newApp := func(env map[string]string) error {
		env[app.EnvHTTPSAddr] = "127.0.0.1:0"
		cfg := config.ForTest(t.TempDir(), env)
		cfg.TLSMode, cfg.Hostname, cfg.HTTPAddr = "acme", "mail.example.com", "off"
		a, err := app.New(context.Background(), cfg, slog.New(slog.DiscardHandler))
		if err == nil {
			a.Shutdown(context.Background())
		}
		return err
	}
	if err := newApp(map[string]string{}); err == nil || !strings.Contains(err.Error(), "UPLANCEMAIL_HTTP_ADDR") {
		t.Errorf("http-01 without the HTTP listener: %v", err)
	}
	if err := newApp(map[string]string{envChallenge: ChallengeDNS, envCFToken: "x"}); err != nil {
		t.Errorf("dns-01 without the HTTP listener: %v", err)
	}
}

func TestExtraNames(t *testing.T) {
	p := newTestProvider(t, t.TempDir(), map[string]string{envDomains: "mail.casacloner.com"})
	now := time.Now().Truncate(time.Second)
	p.now = func() time.Time { return now }
	day := 24 * time.Hour
	var requested [][]string
	broken := "mta-sts.broken.example"
	fi := &fakeIssuer{make: func(d []string) ([]byte, []byte) { return makeCert(t, d, now.Add(-time.Hour), now.Add(90*day)) }}
	p.issuer = issuerFunc(func(ctx context.Context, d []string) ([]byte, []byte, error) {
		requested = append(requested, d)
		if slices.Contains(d, broken) {
			return nil, nil, errors.New("acme: obtain: invalid response from http://" + broken + "/.well-known/acme-challenge/x: 404")
		}
		return fi.Obtain(ctx, d)
	})
	extra := []string{"MTA-STS.Example.org.", "mail.uplance.cloud", "*.wild.example", "not a name", "mta-sts.example.org"}
	p.AddNames(func(context.Context) []string { return extra })
	select {
	case <-p.kick:
	default:
		t.Error("AddNames did not wake the renewal loop")
	}

	// Valid, new names are added once; invalid ones and duplicates are skipped.
	p.step(context.Background())
	if want := "[mail.uplance.cloud mail.casacloner.com mta-sts.example.org]"; len(requested) != 1 || fmt.Sprint(requested[0]) != want {
		t.Fatalf("requested %v, want %s", requested, want)
	}
	if got := served(t, p).DNSNames; len(got) != 3 {
		t.Fatalf("served %v", got)
	}

	// A new extra name triggers a request (a day after the last one, see
	// TestExtraNamesSpacedOut); when it fails, the next attempt leaves extra
	// names out, and the configured names keep working.
	extra = append(extra, broken)
	now = now.Add(day)
	p.Refresh()
	wait := p.step(context.Background())
	if len(requested) != 2 || !slices.Contains(requested[1], broken) || wait != 2*time.Minute {
		t.Fatalf("with the broken name: requested %v wait %v", requested, wait)
	}
	st := p.files.loadState()
	if !st.ExtrasFailedAt.Equal(now) || st.Failures != 1 {
		t.Fatalf("state after failure: %+v", st)
	}
	now = now.Add(3 * time.Minute)
	p.step(context.Background()) // configured names only: the current certificate covers them
	if len(requested) != 2 {
		t.Fatalf("re-requested during the extras pause: %v", requested[2:])
	}
	if st := p.files.loadState(); st.Failures != 0 || st.ExtrasFailedAt.IsZero() {
		t.Fatalf("state after the pause began: %+v", st)
	}
	// A day later the extra names are tried again.
	now = now.Add(day)
	p.step(context.Background())
	if len(requested) != 3 || !slices.Contains(requested[2], broken) {
		t.Fatalf("after a day: %v", requested)
	}
	// Once the name is fixed it is included and the state is clean.
	broken = "never.example"
	now = now.Add(day + time.Minute)
	p.step(context.Background())
	if len(requested) != 4 || len(served(t, p).DNSNames) != 4 {
		t.Fatalf("fixed: requested %v served %v", requested, served(t, p).DNSNames)
	}
	if st := p.files.loadState(); !st.empty() {
		t.Errorf("state not cleared: %+v", st)
	}
}

// One customer's host that the CA refuses (its DNS pointed here when we
// looked, but a CAA record forbids the CA, or the CA sees another address)
// used to take every extra name off the certificate, at each renewal and
// for as long as the host stayed listed. Only the refused name is left out.
func TestRefusedExtraNameDoesNotBlockOthers(t *testing.T) {
	p := newTestProvider(t, t.TempDir(), nil)
	now := time.Now().Truncate(time.Second)
	p.now = func() time.Time { return now }
	day := 24 * time.Hour
	const good, evil, late = "mta-sts.customer.example", "mta-sts.evil.example", "mta-sts.late.example"
	var requested [][]string
	fi := &fakeIssuer{make: func(d []string) ([]byte, []byte) { return makeCert(t, d, now.Add(-time.Hour), now.Add(90*day)) }}
	p.issuer = issuerFunc(func(ctx context.Context, d []string) ([]byte, []byte, error) {
		requested = append(requested, d)
		if slices.Contains(d, evil) {
			// lego's text for a failed challenge (challenge/resolver/errors.go).
			return nil, nil, errors.New("acme: obtain: error: one or more domains had a problem:\n[" + evil +
				"] acme: error: 403 :: urn:ietf:params:acme:error:caa :: CAA record for " + evil + " prevents issuance\n")
		}
		return fi.Obtain(ctx, d)
	})
	extra := []string{good}
	p.AddNames(func(context.Context) []string { return extra })
	p.step(context.Background())
	if got := served(t, p).DNSNames; len(got) != 2 {
		t.Fatalf("served %v", got)
	}

	// The refused name fails one order; the retry keeps the good name and
	// takes a name that was added meanwhile.
	extra = []string{good, evil}
	now = now.Add(day)
	if wait := p.step(context.Background()); wait != 2*time.Minute || len(requested) != 2 {
		t.Fatalf("with the refused name: requested %v wait %v", requested, wait)
	}
	if st := p.files.loadState(); !st.ExtrasFailedAt.IsZero() || !st.BadExtras[evil].Equal(now) || len(st.BadExtras) != 1 {
		t.Fatalf("state after the refusal: %+v", st)
	}
	extra = []string{good, evil, late}
	now = now.Add(3 * time.Minute)
	p.step(context.Background())
	want := fmt.Sprint([]string{"mail.uplance.cloud", good, late})
	if len(requested) != 3 || fmt.Sprint(requested[2]) != want || fmt.Sprint(served(t, p).DNSNames) != want {
		t.Fatalf("requested %v, served %v, want %s", requested, served(t, p).DNSNames, want)
	}

	// A renewal within the day leaves the refused name out and keeps the others.
	now = now.Add(20 * time.Hour)
	p.cert.Store(nil)
	p.step(context.Background())
	if len(requested) != 4 || fmt.Sprint(requested[3]) != want {
		t.Fatalf("renewal: requested %v, want %s", requested[3:], want)
	}

	// A day after the refusal (and the last certificate) it is tried again
	// (once), then left out again.
	now = now.Add(25 * time.Hour)
	p.step(context.Background())
	if len(requested) != 5 || !slices.Contains(requested[4], evil) {
		t.Fatalf("after a day: %v", requested[4:])
	}
	now = now.Add(3 * time.Minute)
	p.step(context.Background())
	if len(requested) != 5 || fmt.Sprint(served(t, p).DNSNames) != want {
		t.Fatalf("after the second refusal: requested %v, served %v", requested[5:], served(t, p).DNSNames)
	}
	if st := p.files.loadState(); st.Failures != 0 || len(st.BadExtras) != 1 {
		t.Fatalf("state: %+v", st)
	}
}

// Orders that only add extra names are a day apart: customers choose how
// often new names appear, and each certificate counts against the CA's
// weekly limit for our own names, which a customer adding and deleting
// domains could otherwise use up before our renewal.
func TestExtraNamesSpacedOut(t *testing.T) {
	p := newTestProvider(t, t.TempDir(), nil)
	now := time.Now().Truncate(time.Second)
	p.now = func() time.Time { return now }
	day := 24 * time.Hour
	fi := &fakeIssuer{make: func(d []string) ([]byte, []byte) { return makeCert(t, d, now, now.Add(90*day)) }}
	p.issuer = fi
	extra := []string{"mta-sts.a1.example"}
	p.AddNames(func(context.Context) []string { return extra })
	p.step(context.Background())
	if fi.calls != 1 || len(served(t, p).DNSNames) != 2 {
		t.Fatalf("first certificate: calls %d, served %v", fi.calls, served(t, p).DNSNames)
	}

	extra = []string{"mta-sts.a2.example"}
	now = now.Add(time.Hour)
	if wait := p.step(context.Background()); fi.calls != 1 || wait != 12*time.Hour {
		t.Fatalf("new extra name an hour later: calls %d, wait %v", fi.calls, wait)
	}
	now = now.Add(day - time.Hour)
	p.step(context.Background())
	if got := served(t, p).DNSNames; fi.calls != 2 || !slices.Contains(got, "mta-sts.a2.example") {
		t.Fatalf("a day later: calls %d, served %v", fi.calls, got)
	}

	// A renewal that is due is not held back.
	extra = []string{"mta-sts.a3.example"}
	now = now.Add(89 * day)
	p.step(context.Background())
	if got := served(t, p).DNSNames; fi.calls != 3 || !slices.Contains(got, "mta-sts.a3.example") {
		t.Fatalf("renewal: calls %d, served %v", fi.calls, got)
	}
}

type issuerFunc func(ctx context.Context, domains []string) ([]byte, []byte, error)

func (f issuerFunc) Obtain(ctx context.Context, d []string) ([]byte, []byte, error) { return f(ctx, d) }

// The production case of the openpgpkey names (internal/wkd): the source is
// added in Init but knows its names only after its first DNS check, the
// certificate (configured + mta-sts names) is older than a day, and the
// state still holds an extras failure from an earlier version. Refresh must
// re-order with the new names, and each decision is logged at INFO.
func TestExtraNamesFromLaterCheck(t *testing.T) {
	p := newTestProvider(t, t.TempDir(), map[string]string{envDomains: "mail.casacloner.com"})
	var logs strings.Builder
	p.log = slog.New(slog.NewTextHandler(&logs, nil))
	now := time.Now().Truncate(time.Second)
	p.now = func() time.Time { return now }
	day := 24 * time.Hour
	old := []string{"mail.uplance.cloud", "mail.casacloner.com", "mta-sts.uplance.cloud"}
	certPEM, keyPEM := makeCert(t, old, now.Add(-10*day), now.Add(80*day))
	if err := p.install(certPEM, keyPEM, old); err != nil {
		t.Fatal(err)
	}
	var requested [][]string
	p.issuer = issuerFunc(func(_ context.Context, d []string) ([]byte, []byte, error) {
		requested = append(requested, d)
		c, k := makeCert(t, d, now.Add(-time.Hour), now.Add(90*day))
		return c, k, nil
	})
	p.AddNames(func(context.Context) []string { return []string{"mta-sts.uplance.cloud"} }) // domains module
	var pointing []string
	p.AddNames(func(context.Context) []string { return pointing }) // wkd, before its first check

	// Fresh extras failure: left out, and the log says why.
	p.files.saveState(state{ExtrasFailedAt: now.Add(-time.Hour)})
	p.step(context.Background())
	if len(requested) != 0 || !strings.Contains(logs.String(), "extra names left out: an order with them failed") {
		t.Fatalf("requested %v\n%s", requested, logs.String())
	}

	// The failure is from the v1.3.0 start, two days ago: no longer a gate.
	p.files.saveState(state{ExtrasFailedAt: now.Add(-2 * day)})
	p.step(context.Background())
	if len(requested) != 0 {
		t.Fatalf("ordered without a new name: %v", requested)
	}
	pointing = []string{"openpgpkey.casacloner.com", "openpgpkey.uplance.cloud"}
	p.Refresh()
	logs.Reset()
	p.step(context.Background())
	want := "[mail.uplance.cloud mail.casacloner.com mta-sts.uplance.cloud openpgpkey.casacloner.com openpgpkey.uplance.cloud]"
	if len(requested) != 1 || fmt.Sprint(requested[0]) != want {
		t.Fatalf("requested %v, want %s\n%s", requested, want, logs.String())
	}
	if !strings.Contains(logs.String(), "re-ordering the certificate with extra names") ||
		!strings.Contains(logs.String(), "openpgpkey.uplance.cloud") {
		t.Fatalf("no re-order line:\n%s", logs.String())
	}
	if got := served(t, p).DNSNames; len(got) != 5 {
		t.Fatalf("served %v", got)
	}
}
