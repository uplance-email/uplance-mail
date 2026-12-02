package outbound

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/dkimkeys"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

func (h *harness) userDomain(name string, owner int64, dkim bool) *store.Domain {
	h.t.Helper()
	ctx := context.Background()
	d, err := h.st.CreateDomain(ctx, store.CreateDomainParams{Name: name, Kind: store.DomainUser, OwnerUserID: owner, Verified: true})
	if err != nil {
		h.t.Fatal(err)
	}
	if dkim {
		key, err := dkimkeys.Generate()
		if err != nil {
			h.t.Fatal(err)
		}
		if err := h.st.SetDomainDKIM(ctx, d.ID, "sel1", key); err != nil {
			h.t.Fatal(err)
		}
	}
	return d
}

func (h *harness) bucket(b string) int {
	return h.count(`SELECT count(*) FROM rate_limit_events WHERE bucket = ?`, b)
}

func isLimit(err error, name string) bool {
	var le *submit.LimitError
	return errors.As(err, &le) && le.Limit == name
}

// C1 + H3: forwards are charged to the forwarding address's owner and
// capped per user and globally; mailboxes on a user-owned domain bill the
// domain owner.
func TestForwardAndDomainBilling(t *testing.T) {
	h := setup(t, nil, apptest.WithEnv("UPLANCEMAIL_OUTBOUND_FORWARD_PER_DAY", "2"),
		apptest.WithEnv("UPLANCEMAIL_OUTBOUND_FORWARD_GLOBAL_PER_HOUR", "5"))
	ctx := context.Background()
	own := h.userDomain("own.test", h.alice.ID, false)
	if _, err := h.st.CreateAddress(ctx, store.CreateAddressParams{DomainID: own.ID, LocalPart: "fwd", Kind: store.AddressAlias,
		Forwards: []string{"x@remote.test"}}); err != nil {
		t.Fatal(err)
	}
	carol := h.env.User("carol@own.test", pw)
	msg := simpleMsg("someone@far.test", "fwd@own.test", "fwd")
	fwd := func(forFor string, rcpts ...string) error {
		_, err := h.submit(submit.Submission{Kind: submit.KindForward, MailFrom: "someone@far.test", ForwardedFor: forFor, Rcpts: rcpts}, msg)
		return err
	}

	// Alias on alice's domain: billed to alice.
	if err := fwd("fwd@own.test", "a@remote.test", "b@remote.test"); err != nil {
		t.Fatal(err)
	}
	if n := h.bucket(sendBucket(h.alice.ID)); n != 2 {
		t.Errorf("alice's send bucket after forwards: %d, want 2", n)
	}
	if err := fwd("fwd@own.test", "c@remote.test"); !isLimit(err, "forward-day") {
		t.Errorf("per-user forward cap: %v", err)
	}

	// carol's mail is billed to alice (owner of own.test), whose day limit is 3.
	three := int64(3)
	if err := h.st.SetUserSendLimits(ctx, h.alice.ID, nil, &three); err != nil {
		t.Fatal(err)
	}
	carolSub := func(to string) error {
		_, err := h.submit(submit.Submission{Kind: submit.KindUser, UserID: carol.ID, MailFrom: "carol@own.test", Rcpts: []string{to}},
			simpleMsg("carol@own.test", to, "c"))
		return err
	}
	if err := carolSub("d@remote.test"); err != nil {
		t.Fatalf("carol within alice's limit: %v", err)
	}
	if err := carolSub("e@remote.test"); !isLimit(err, "day") {
		t.Errorf("carol over alice's limit: %v", err)
	}
	if n := h.bucket(sendBucket(carol.ID)); n != 0 {
		t.Errorf("carol was billed herself: %d", n)
	}
	// BillTo overrides.
	if _, err := h.submit(submit.Submission{Kind: submit.KindUser, UserID: carol.ID, BillTo: carol.ID, MailFrom: "carol@own.test",
		Rcpts: []string{"f@remote.test"}}, simpleMsg("carol@own.test", "f@remote.test", "c")); err != nil {
		t.Errorf("BillTo carol: %v", err)
	}

	// Global hourly cap: 2 used; bob's mailbox forward (2) fits, an unbilled one does not.
	if err := fwd("bob@example.test", "g@remote.test", "h@remote.test"); err != nil {
		t.Fatal(err)
	}
	if n := h.bucket(sendBucket(h.bob.ID)); n != 2 {
		t.Errorf("bob's send bucket: %d", n)
	}
	if err := fwd("nobody@nowhere.test", "i@remote.test", "j@remote.test"); !isLimit(err, "forward-hour") {
		t.Errorf("global forward cap: %v", err)
	}
}

// H4: queued bytes per billed user are capped.
func TestQueueBytesCap(t *testing.T) {
	msg := simpleMsg("alice@example.test", "x@remote.test", "bytes")
	h := setup(t, nil, apptest.WithEnv("UPLANCEMAIL_OUTBOUND_QUEUE_BYTES_PER_USER", "250"))
	h.q.setNet(netDeps{}) // offline: everything stays queued
	if len(msg) > 250 || 2*len(msg) <= 250 {
		t.Fatalf("test message size %d does not fit the cap", len(msg))
	}
	if _, err := h.userSubmit("alice@example.test", []string{"x@remote.test", "y@remote.test"}, msg); err != nil {
		t.Fatal(err)
	}
	if _, err := h.userSubmit("alice@example.test", []string{"z@remote.test"}, msg); !isLimit(err, "queue-bytes") {
		t.Errorf("second message: %v", err)
	}
	_, err := h.submit(submit.Submission{Kind: submit.KindForward, MailFrom: "s@far.test", ForwardedFor: "alice@example.test",
		Rcpts: []string{"w@remote.test"}}, msg)
	if !isLimit(err, "queue-bytes") {
		t.Errorf("forward billed to alice: %v", err)
	}
	// Other users are unaffected.
	if _, err := h.submit(submit.Submission{Kind: submit.KindUser, UserID: h.bob.ID, MailFrom: "bob@example.test", Rcpts: []string{"x@remote.test"}},
		simpleMsg("bob@example.test", "x@remote.test", "b")); err != nil {
		t.Errorf("bob: %v", err)
	}
}

// H2: a forward whose From is a hosted tenant domain is not signed with
// that tenant's key, only with the forwarder's.
func TestForwardNotSignedForHeaderFrom(t *testing.T) {
	h := setup(t, nil)
	h.userDomain("victim.test", h.bob.ID, true)
	for _, sub := range []submit.Submission{
		{Kind: submit.KindForward, MailFrom: "ceo@victim.test", ForwardedFor: "list@example.test", Rcpts: []string{"x@remote.test"}},
		{Kind: submit.KindSystem, MailFrom: "", Rcpts: []string{"y@remote.test"}},
	} {
		if _, err := h.submit(sub, simpleMsg("ceo@victim.test", "x@remote.test", "pay this")); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "both deliveries", func() bool { return len(h.mx.received()) == 2 })
	for _, m := range h.mx.received() {
		head := string(m.data[:strings.Index(string(m.data), "\r\n\r\n")])
		head = strings.ReplaceAll(strings.ReplaceAll(head, "\r\n", ""), " ", "")
		if strings.Contains(head, "d=victim.test") {
			t.Errorf("signed with the forged From domain's key:\n%s", head)
		}
		if m.rcpts[0] == "x@remote.test" && !strings.Contains(head, "d=example.test") {
			t.Errorf("forward not signed for the forwarding domain:\n%s", head)
		}
	}
}

// M3: failed forwards bounce only to authenticated senders, rate-limited
// per sender domain.
func TestForwardBackscatter(t *testing.T) {
	h := setup(t, nil, apptest.WithEnv("UPLANCEMAIL_OUTBOUND_FORWARD_DSN_PER_HOUR", "1"))
	dsns := func() int { return h.count(`SELECT count(*) FROM outbound_messages WHERE source = 'dsn'`) }
	fwd := func(auth submit.SenderAuth, rcpt string) {
		t.Helper()
		rec, err := h.submit(submit.Submission{Kind: submit.KindForward, MailFrom: "someone@far.test", ForwardedFor: "team@example.test",
			Rcpts: []string{rcpt}, OriginAuth: auth}, simpleMsg("someone@far.test", "team@example.test", "evil subject"))
		if err != nil {
			t.Fatal(err)
		}
		h.waitRcpt(rec.ID, rcpt, func(s rcptState) bool { return s.status == "failed" })
		time.Sleep(100 * time.Millisecond)
	}
	fwd(submit.SenderAuth{SPF: "fail"}, "perm1@remote.test")
	if n := dsns(); n != 0 {
		t.Errorf("DSN to an unauthenticated forward sender: %d", n)
	}
	fwd(submit.SenderAuth{SPF: "pass"}, "perm2@remote.test")
	if n := dsns(); n != 1 {
		t.Errorf("DSN to an authenticated sender: %d, want 1", n)
	}
	fwd(submit.SenderAuth{DMARC: "pass"}, "perm3@remote.test")
	if n := dsns(); n != 1 {
		t.Errorf("forward DSNs not rate-limited per sender domain: %d", n)
	}
}

// L1: only global unicast addresses are dialed, by SMTP and MTA-STS alike.
func TestSafeDialer(t *testing.T) {
	for s, want := range map[string]bool{
		"8.8.8.8": true, "2a00:1450::1": true, "127.0.0.1": false, "10.1.2.3": false, "100.64.0.1": false, "0.1.2.3": false,
		"192.0.0.8": false, "169.254.169.254": false, "198.18.0.1": false, "203.0.113.5": false, "224.0.0.1": false,
		"::1": false, "::": false, "::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false, "64:ff9b::a00:1": false,
		"fd00::1": false, "fe80::1": false, "2001:db8::1": false, "2002:a00:1::1": false, "::ffff:8.8.8.8": true,
	} {
		if got := isPublicIP(net.ParseIP(s)); got != want {
			t.Errorf("isPublicIP(%s) = %v, want %v", s, got, want)
		}
	}

	d := newSafeDialer(Options{DialTimeout: 5 * time.Second})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var blocked *errBlockedAddr
	if c, err := d.DialContext(context.Background(), "tcp", l.Addr().String()); !errors.As(err, &blocked) {
		if c != nil {
			c.Close()
		}
		t.Errorf("SMTP dial to loopback: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("version: STSv1\n"))
	}))
	defer srv.Close()
	if _, err := newHTTPPolicyFetcher(d).get(context.Background(), srv.URL); !errors.As(err, &blocked) {
		t.Errorf("MTA-STS fetch from loopback: %v", err)
	}

	q := &Queue{opts: Options{IPMode: "prefer-ipv4"}}
	ips := q.orderIPs([]net.IPAddr{{IP: net.ParseIP("100.64.1.1")}, {IP: net.ParseIP("64:ff9b::7f00:1")}, {IP: net.ParseIP("192.0.0.9")},
		{IP: net.ParseIP("93.184.216.34")}}, false)
	if len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Errorf("orderIPs kept non-public addresses: %v", ips)
	}
}
