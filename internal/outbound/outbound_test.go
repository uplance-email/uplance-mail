package outbound

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"uplancemail/internal/apptest"
	"uplancemail/internal/dkimkeys"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// ---------------------------------------------------------------- fakes

type fakeMsg struct {
	from  string
	rcpts []string
	data  []byte
	tls   bool
	helo  string
	utf8  bool // MAIL FROM had SMTPUTF8
}

// fakeMX is a remote mail server. Recipients starting with "perm" are
// refused permanently, "temp" temporarily.
type fakeMX struct {
	mu   sync.Mutex
	msgs []fakeMsg
	addr string
	srv  *smtp.Server
}

func startFakeMX(t *testing.T, tlsCfg *tls.Config) *fakeMX {
	t.Helper()
	return startFakeMXWith(t, tlsCfg, false)
}

// startFakeMXWith is startFakeMX; utf8 makes it offer SMTPUTF8.
func startFakeMXWith(t *testing.T, tlsCfg *tls.Config, utf8 bool) *fakeMX {
	t.Helper()
	mx := &fakeMX{}
	srv := smtp.NewServer(smtp.BackendFunc(func(c *smtp.Conn) (smtp.Session, error) { return &fakeSess{mx: mx, c: c}, nil }))
	srv.Domain = "mx.remote.test"
	srv.AllowInsecureAuth = true
	srv.TLSConfig = tlsCfg
	srv.EnableSMTPUTF8 = utf8
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mx.addr, mx.srv = l.Addr().String(), srv
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return mx
}

func (m *fakeMX) received() []fakeMsg {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]fakeMsg(nil), m.msgs...)
}

type fakeSess struct {
	mx *fakeMX
	c  *smtp.Conn
	m  fakeMsg
}

func (s *fakeSess) Reset()        { s.m = fakeMsg{} }
func (s *fakeSess) Logout() error { return nil }
func (s *fakeSess) Mail(from string, opts *smtp.MailOptions) error {
	s.m.from = from
	s.m.utf8 = opts != nil && opts.UTF8
	return nil
}
func (s *fakeSess) Rcpt(to string, _ *smtp.RcptOptions) error {
	switch {
	case strings.HasPrefix(to, "perm"):
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "No such user"}
	case strings.HasPrefix(to, "temp"):
		return &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 2, 0}, Message: "Try later"}
	case strings.HasPrefix(to, "policy"):
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "Blocked by policy"}
	}
	s.m.rcpts = append(s.m.rcpts, to)
	return nil
}
func (s *fakeSess) Data(r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.m.data = b
	_, s.m.tls = s.c.TLSConnectionState()
	s.m.helo = s.c.Hostname()
	s.mx.mu.Lock()
	s.mx.msgs = append(s.mx.msgs, s.m)
	s.mx.mu.Unlock()
	return nil
}

type fakeResolver struct {
	mx  map[string][]*net.MX
	txt map[string][]string
}

func notFound(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (r *fakeResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if m, ok := r.mx[name]; ok {
		return m, nil
	}
	return nil, notFound(name)
}

func (r *fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if strings.HasPrefix(host, "nx") {
		return nil, notFound(host)
	}
	return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
}

func (r *fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if t, ok := r.txt[name]; ok {
		return t, nil
	}
	return nil, notFound(name)
}

// fakeDialer connects every address to the fake MX.
type fakeDialer struct{ addr string }

func (d fakeDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", d.addr)
}

type fakeFetcher map[string]string

func (f fakeFetcher) FetchPolicy(_ context.Context, domain string) ([]byte, error) {
	if p, ok := f[domain]; ok {
		return []byte(p), nil
	}
	return nil, errors.New("not found")
}

func selfSigned(t *testing.T, host string) *tls.Config {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// ---------------------------------------------------------------- harness

type harness struct {
	t     *testing.T
	env   *apptest.Env
	q     *Queue
	st    *store.Store
	mx    *fakeMX
	res   *fakeResolver
	alice *store.User
	bob   *store.User
	txt   string // DKIM TXT record of example.test
}

const pw = "correct horse battery"

func setup(t *testing.T, mxTLS *tls.Config, opts ...apptest.Option) *harness {
	t.Helper()
	base := []apptest.Option{apptest.WithEnv("UPLANCEMAIL_OUTBOUND_POLL", "50ms"),
		apptest.WithEnv("UPLANCEMAIL_OUTBOUND_RETRY_MIN", "1h")}
	env := apptest.Start(t, append(base, opts...)...)
	h := &harness{t: t, env: env, q: queueOf(env.App), st: env.App.Store}
	d := env.Domain("example.test")
	key, err := dkimkeys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.st.SetDomainDKIM(context.Background(), d.ID, "sel1", key); err != nil {
		t.Fatal(err)
	}
	if h.txt, err = dkimkeys.TXTRecord(key); err != nil {
		t.Fatal(err)
	}
	h.alice = env.User("alice@example.test", pw)
	h.bob = env.User("bob@example.test", pw)
	h.mx = startFakeMX(t, mxTLS)
	h.res = &fakeResolver{mx: map[string][]*net.MX{"remote.test": {{Host: "mx.remote.test.", Pref: 10}}}, txt: map[string][]string{}}
	h.q.setNet(netDeps{resolver: h.res, dialer: fakeDialer{h.mx.addr}, fetcher: fakeFetcher{}, allowPrivate: true})
	return h
}

func (h *harness) prepare(raw string) *store.Prepared {
	h.t.Helper()
	p, err := h.st.PrepareMessage(context.Background(), strings.NewReader(raw))
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(p.Close)
	return p
}

func (h *harness) submit(sub submit.Submission, raw string) (submit.Receipt, error) {
	sub.Message = h.prepare(raw)
	return h.q.Submit(context.Background(), sub)
}

func (h *harness) userSubmit(from string, rcpts []string, raw string) (submit.Receipt, error) {
	return h.submit(submit.Submission{Kind: submit.KindUser, UserID: h.alice.ID, MailFrom: from, Rcpts: rcpts, Source: "test"}, raw)
}

func simpleMsg(from, to, subject string) string {
	return "From: Alice <" + from + ">\r\nTo: " + to + "\r\nBcc: secret@remote.test\r\nSubject: " + subject +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nHello there.\nSecond line.\r\n"
}

// waitFor polls cond until it is true or fails the test after 10 s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type rcptState struct {
	status, lastStatus, lastError string
	attempts                      int
	next                          int64
}

func (h *harness) rcpt(id int64, rcpt string) rcptState {
	var s rcptState
	err := h.st.Reader().QueryRow(`SELECT status, last_status, last_error, attempts, next_attempt_at FROM outbound_rcpts WHERE message_id = ? AND rcpt = ?`,
		id, rcpt).Scan(&s.status, &s.lastStatus, &s.lastError, &s.attempts, &s.next)
	if err != nil {
		h.t.Fatalf("rcpt %d %s: %v", id, rcpt, err)
	}
	return s
}

func (h *harness) waitRcpt(id int64, rcpt string, cond func(rcptState) bool) rcptState {
	h.t.Helper()
	var s rcptState
	waitFor(h.t, fmt.Sprintf("recipient %s of %d", rcpt, id), func() bool { s = h.rcpt(id, rcpt); return cond(s) })
	return s
}

func (h *harness) inbox(u *store.User) []*store.Message {
	h.t.Helper()
	mb, err := h.st.MailboxBySpecialUse(context.Background(), u.ID, store.SpecialInbox)
	if err != nil {
		h.t.Fatal(err)
	}
	msgs, err := h.st.ListMessages(context.Background(), store.ListParams{MailboxID: mb.ID})
	if err != nil {
		h.t.Fatal(err)
	}
	return msgs
}

func (h *harness) read(m *store.Message) string {
	f, err := h.st.OpenMessage(context.Background(), m)
	if err != nil {
		h.t.Fatal(err)
	}
	defer f.Close()
	b, _ := io.ReadAll(f)
	return string(b)
}

func (h *harness) count(query string, args ...any) int {
	var n int
	if err := h.st.Reader().QueryRow(query, args...).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// ---------------------------------------------------------------- tests

func TestRemoteDeliverySignedAndTLS(t *testing.T) {
	h := setup(t, selfSigned(t, "mx.remote.test"))
	rec, err := h.userSubmit("alice@example.test", []string{"Carol@Remote.TEST", "dave@remote.test"}, simpleMsg("alice@example.test", "carol@remote.test", "hi"))
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "remote delivery", func() bool { return len(h.mx.received()) == 1 })
	got := h.mx.received()[0]
	if got.from != "alice@example.test" || len(got.rcpts) != 2 || got.rcpts[0] != "Carol@remote.test" {
		t.Fatalf("envelope: %+v", got)
	}
	if !got.tls || got.helo != h.env.Cfg.Hostname {
		t.Errorf("tls=%v helo=%q: want opportunistic STARTTLS with our hostname", got.tls, got.helo)
	}
	data := string(got.data)
	head := data[:strings.Index(data, "\r\n\r\n")]
	for _, want := range []string{"DKIM-Signature:", "\r\nDate: ", "\r\nMessage-ID: <"} {
		if !strings.Contains(head, want) {
			t.Errorf("header lacks %q:\n%s", want, head)
		}
	}
	if strings.Contains(data, "Bcc:") || strings.Contains(data, "secret@") {
		t.Errorf("Bcc leaked:\n%s", head)
	}
	if strings.Contains(strings.ReplaceAll(data, "\r\n", ""), "\n") {
		t.Error("bare LF in transmitted message")
	}
	vs, err := dkim.VerifyWithOptions(bytes.NewReader(got.data), &dkim.VerifyOptions{LookupTXT: func(name string) ([]string, error) {
		if name == "sel1._domainkey.example.test" {
			return []string{h.txt}, nil
		}
		return nil, notFound(name)
	}})
	if err != nil || len(vs) != 1 || vs[0].Err != nil || vs[0].Domain != "example.test" {
		t.Fatalf("DKIM verification: %v %+v", err, vs)
	}
	h.waitRcpt(rec.ID, "dave@remote.test", func(s rcptState) bool { return s.status == "delivered" })
	var blob sql.NullInt64
	h.st.Reader().QueryRow(`SELECT blob_id FROM outbound_messages WHERE id = ?`, rec.ID).Scan(&blob)
	if blob.Valid {
		t.Error("blob still retained after the last recipient")
	}
	if n := h.count(`SELECT n FROM outbound_daily WHERE metric = 'delivered'`); n != 2 {
		t.Errorf("delivered counter %d", n)
	}
}

func TestLocalDelivery(t *testing.T) {
	h := setup(t, nil)
	rec, err := h.userSubmit("alice@example.test", []string{"bob@example.test"}, simpleMsg("alice@example.test", "bob@example.test", "local one"))
	if err != nil {
		t.Fatal(err)
	}
	h.waitRcpt(rec.ID, "bob@example.test", func(s rcptState) bool { return s.status == "delivered" })
	in := h.inbox(h.bob)
	if len(in) != 1 || in[0].Subject != "local one" {
		t.Fatalf("bob's inbox: %+v", in)
	}
	raw := h.read(in[0])
	if !strings.HasPrefix(raw, "Return-Path: <alice@example.test>\r\n") || strings.Contains(raw, "Bcc:") || !strings.Contains(raw, "Message-ID:") {
		t.Errorf("local copy:\n%s", raw)
	}
	// Our "none" verdict comes before the message's own header fields.
	if i, j := strings.Index(raw, "Authentication-Results: mail.test; none\r\n"), strings.Index(raw, "Message-ID:"); i < 0 || i > j {
		t.Errorf("no local verdict on top:\n%s", raw)
	}
	if len(h.mx.received()) != 0 {
		t.Error("local recipient went over SMTP")
	}
}

func TestPermanentFailureDSN(t *testing.T) {
	h := setup(t, nil)
	rec, err := h.userSubmit("alice@example.test", []string{"perm1@remote.test", "ok@remote.test"}, simpleMsg("alice@example.test", "x@remote.test", "doomed"))
	if err != nil {
		t.Fatal(err)
	}
	ev := h.env.App.Bus.Subscribe(h.alice.ID, 64)
	defer ev.Close()
	s := h.waitRcpt(rec.ID, "perm1@remote.test", func(s rcptState) bool { return s.status == "failed" })
	if s.lastStatus != "5.1.1" || !strings.Contains(s.lastError, "No such user") {
		t.Errorf("failure: %+v", s)
	}
	h.waitRcpt(rec.ID, "ok@remote.test", func(s rcptState) bool { return s.status == "delivered" })
	var dsn *store.Message
	waitFor(t, "DSN in alice's inbox", func() bool {
		for _, m := range h.inbox(h.alice) {
			if strings.HasPrefix(m.Subject, "Undelivered Mail") {
				dsn = m
				return true
			}
		}
		return false
	})
	raw := h.read(dsn)
	for _, want := range []string{"multipart/report; report-type=delivery-status", "Final-Recipient: rfc822; perm1@remote.test",
		"Action: failed", "Status: 5.1.1", "Diagnostic-Code: smtp; 550 5.1.1", "Remote-MTA: dns; mx.remote.test", "Subject: doomed",
		"Auto-Submitted: auto-replied"} {
		if !strings.Contains(raw, want) {
			t.Errorf("DSN lacks %q", want)
		}
	}
	if strings.Contains(raw, "ok@remote.test") && strings.Contains(raw, "Final-Recipient: rfc822; ok@") {
		t.Error("DSN lists a delivered recipient")
	}
	// The DSN itself went through the queue with the null sender.
	if n := h.count(`SELECT count(*) FROM outbound_messages WHERE source = 'dsn' AND mail_from = '' AND kind = 'system'`); n != 1 {
		t.Errorf("queued DSNs: %d", n)
	}
	select {
	case e := <-ev.C:
		for e.Type != EventFailed {
			e = <-ev.C
		}
	case <-time.After(5 * time.Second):
		t.Error("no outbound.failed event")
	}

	// Never bounce a bounce: a null-sender message that fails produces nothing.
	before := h.count(`SELECT count(*) FROM outbound_messages`)
	rec2, err := h.submit(submit.Submission{Kind: submit.KindSystem, MailFrom: "", Rcpts: []string{"perm2@remote.test"}, Source: "rules"},
		simpleMsg("alice@example.test", "perm2@remote.test", "auto reply"))
	if err != nil {
		t.Fatal(err)
	}
	h.waitRcpt(rec2.ID, "perm2@remote.test", func(s rcptState) bool { return s.status == "failed" })
	time.Sleep(200 * time.Millisecond)
	if n := h.count(`SELECT count(*) FROM outbound_messages`); n != before+1 {
		t.Errorf("a bounce was bounced: %d -> %d messages", before, n)
	}
}

func TestRetryBackoffAndExpiry(t *testing.T) {
	h := setup(t, nil, apptest.WithEnv("UPLANCEMAIL_OUTBOUND_DELAY_NOTIFY", "1h"))
	rec, err := h.userSubmit("alice@example.test", []string{"temp@remote.test"}, simpleMsg("alice@example.test", "temp@remote.test", "later"))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	s := h.waitRcpt(rec.ID, "temp@remote.test", func(s rcptState) bool { return s.attempts == 1 })
	if s.status != "queued" || s.lastStatus != "4.2.0" {
		t.Fatalf("deferred state: %+v", s)
	}
	if d := time.UnixMilli(s.next).Sub(start); d < 50*time.Minute || d > 70*time.Minute {
		t.Errorf("first retry in %s, want ~1h", d)
	}
	// Two hours later: a "delayed" notice (once).
	h.st.Write(context.Background(), func(tx *store.Tx) error {
		tx.ExecContext(context.Background(), `UPDATE outbound_messages SET created_at = ? WHERE id = ?`, time.Now().Add(-2*time.Hour).UnixMilli(), rec.ID)
		_, err := tx.ExecContext(context.Background(), `UPDATE outbound_rcpts SET next_attempt_at = 0 WHERE message_id = ?`, rec.ID)
		return err
	})
	h.q.Wake()
	h.waitRcpt(rec.ID, "temp@remote.test", func(s rcptState) bool { return s.attempts == 2 })
	waitFor(t, "delay DSN", func() bool {
		for _, m := range h.inbox(h.alice) {
			if strings.HasPrefix(m.Subject, "Delivery Status Notification (Delay)") {
				return strings.Contains(h.read(m), "Action: delayed")
			}
		}
		return false
	})
	// Older than the maximum age: give up and bounce.
	h.st.Write(context.Background(), func(tx *store.Tx) error {
		tx.ExecContext(context.Background(), `UPDATE outbound_messages SET created_at = ? WHERE id = ?`, time.Now().Add(-6*24*time.Hour).UnixMilli(), rec.ID)
		_, err := tx.ExecContext(context.Background(), `UPDATE outbound_rcpts SET next_attempt_at = 0 WHERE message_id = ?`, rec.ID)
		return err
	})
	h.q.Wake()
	s = h.waitRcpt(rec.ID, "temp@remote.test", func(s rcptState) bool { return s.status == "failed" })
	if s.lastStatus != "4.4.7" {
		t.Errorf("expired status %q", s.lastStatus)
	}
	waitFor(t, "failure DSN", func() bool {
		for _, m := range h.inbox(h.alice) {
			if strings.HasPrefix(m.Subject, "Undelivered") {
				return strings.Contains(h.read(m), "Status: 4.4.7")
			}
		}
		return false
	})
}

func TestBackoff(t *testing.T) {
	q := &Queue{opts: Options{RetryMin: 5 * time.Minute, RetryMax: 4 * time.Hour}}
	prev := time.Duration(0)
	for n := 1; n <= 12; n++ {
		d := q.backoff(n)
		want := min(5*time.Minute<<(n-1), 4*time.Hour)
		if d < want*9/10 || d > want*11/10 {
			t.Errorf("backoff(%d) = %s, want ~%s", n, d, want)
		}
		if n < 7 && d <= prev*3/2 {
			t.Errorf("backoff not growing: %s after %s", d, prev)
		}
		prev = d
	}
}

func TestDNSOutcomes(t *testing.T) {
	h := setup(t, nil)
	h.res.mx["nullmx.test"] = []*net.MX{{Host: ".", Pref: 0}}
	rec, err := h.userSubmit("alice@example.test", []string{"a@nullmx.test", "b@nxdomain.test", "c@implicit.test"},
		simpleMsg("alice@example.test", "a@nullmx.test", "dns"))
	if err != nil {
		t.Fatal(err)
	}
	if s := h.waitRcpt(rec.ID, "a@nullmx.test", func(s rcptState) bool { return s.status != "queued" }); s.status != "failed" || s.lastStatus != "5.1.10" {
		t.Errorf("null MX: %+v", s)
	}
	// nxdomain.test has no MX and its A lookup fails ("nx" prefix).
	if s := h.waitRcpt(rec.ID, "b@nxdomain.test", func(s rcptState) bool { return s.status != "queued" }); s.status != "failed" || s.lastStatus != "5.1.2" {
		t.Errorf("nonexistent domain: %+v", s)
	}
	// implicit.test has no MX but an address: delivered to it.
	h.waitRcpt(rec.ID, "c@implicit.test", func(s rcptState) bool { return s.status == "delivered" })
}

func TestMTASTS(t *testing.T) {
	h := setup(t, nil) // the fake MX offers no STARTTLS
	h.res.mx["secure.test"] = []*net.MX{{Host: "mx.secure.test", Pref: 10}}
	h.res.mx["other.test"] = []*net.MX{{Host: "mx.elsewhere.test", Pref: 10}}
	h.res.mx["testing.test"] = []*net.MX{{Host: "mx.testing.test", Pref: 10}}
	for _, d := range []string{"secure.test", "other.test", "testing.test"} {
		h.res.txt["_mta-sts."+d] = []string{"v=STSv1; id=20240101"}
	}
	h.q.setNet(netDeps{resolver: h.res, dialer: fakeDialer{h.mx.addr}, allowPrivate: true, fetcher: fakeFetcher{
		"secure.test":  "version: STSv1\nmode: enforce\nmx: *.secure.test\nmax_age: 86400\n",
		"other.test":   "version: STSv1\nmode: enforce\nmx: mx.other.test\nmax_age: 86400\n",
		"testing.test": "version: STSv1\nmode: testing\nmx: mx.testing.test\nmax_age: 86400\n",
	}})
	rec, err := h.userSubmit("alice@example.test", []string{"a@secure.test", "b@other.test", "c@testing.test"}, simpleMsg("alice@example.test", "a@secure.test", "sts"))
	if err != nil {
		t.Fatal(err)
	}
	if s := h.waitRcpt(rec.ID, "a@secure.test", func(s rcptState) bool { return s.attempts > 0 }); s.status != "queued" || s.lastStatus != "4.7.4" {
		t.Errorf("enforce without STARTTLS must defer: %+v", s)
	}
	if s := h.waitRcpt(rec.ID, "b@other.test", func(s rcptState) bool { return s.attempts > 0 }); s.status != "queued" || s.lastStatus != "4.7.5" {
		t.Errorf("enforce with non-matching MX must defer: %+v", s)
	}
	h.waitRcpt(rec.ID, "c@testing.test", func(s rcptState) bool { return s.status == "delivered" })
	if n := h.count(`SELECT count(*) FROM outbound_mtasts`); n != 3 {
		t.Errorf("cached policies: %d", n)
	}
}

func TestMTASTSParsing(t *testing.T) {
	p, err := parsePolicy([]byte("version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.example.net\r\nmax_age: 604800\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{"mail.example.com": true, "MAIL.example.com.": true, "a.example.net": true,
		"a.b.example.net": false, "example.net": false, "evil.com": false} {
		if p.matches(host) != want {
			t.Errorf("matches(%s) = %v", host, !want)
		}
	}
	for _, bad := range []string{"mode: enforce\nmx: a\nmax_age: 1", "version: STSv1\nmode: enforce\nmax_age: 1", "version: STSv1\nmode: x\nmx: a\nmax_age: 1"} {
		if _, err := parsePolicy([]byte(bad)); err == nil {
			t.Errorf("accepted bad policy %q", bad)
		}
	}
	if id := stsTXTID([]string{"v=STSv1; id=abc"}); id != "abc" {
		t.Errorf("id %q", id)
	}
	if id := stsTXTID([]string{"v=STSv1; id=a", "v=STSv1; id=b"}); id != "" {
		t.Error("two records must mean no policy")
	}
}

func TestSubmitPolicy(t *testing.T) {
	h := setup(t, nil)
	ctx := context.Background()
	msg := simpleMsg("alice@example.test", "x@remote.test", "p")
	if _, err := h.userSubmit("bob@example.test", []string{"x@remote.test"}, msg); !errors.Is(err, submit.ErrSenderRefused) {
		t.Errorf("foreign envelope sender: %v", err)
	}
	if _, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, simpleMsg("bob@example.test", "x@remote.test", "p")); !errors.Is(err, submit.ErrSenderRefused) {
		t.Errorf("foreign header From: %v", err)
	}
	if _, err := h.userSubmit("alice+tag@example.test", []string{"x@remote.test"}, simpleMsg("alice+news@example.test", "x@remote.test", "p")); err != nil {
		t.Errorf("+tag sender: %v", err)
	}
	var re *submit.RecipientError
	if _, err := h.userSubmit("alice@example.test", []string{"nobody@example.test"}, msg); !errors.As(err, &re) {
		t.Errorf("unknown local recipient: %v", err)
	}
	if _, err := h.userSubmit("alice@example.test", []string{"bad address@x"}, msg); !errors.As(err, &re) {
		t.Errorf("malformed recipient: %v", err)
	}
	if _, err := h.userSubmit("alice@example.test", nil, msg); !errors.Is(err, submit.ErrNoRecipients) {
		t.Errorf("no recipients: %v", err)
	}

	// Per-hour recipient limit.
	two := int64(4) // one recipient was already used by the +tag submission above
	if err := h.st.SetUserSendLimits(ctx, h.alice.ID, &two, nil); err != nil {
		t.Fatal(err)
	}
	var le *submit.LimitError
	if _, err := h.userSubmit("alice@example.test", []string{"a@remote.test", "b@remote.test"}, msg); err != nil {
		t.Fatalf("within limit: %v", err)
	}
	if _, err := h.userSubmit("alice@example.test", []string{"c@remote.test", "d@remote.test"}, msg); !errors.As(err, &le) || le.Limit != "hour" || le.Max != 4 || le.RetryAfter == 0 {
		t.Errorf("hour limit: %v", err)
	}
	// A failed submission records nothing; one more recipient still fits.
	if _, err := h.userSubmit("alice@example.test", []string{"c@remote.test"}, msg); err != nil {
		t.Errorf("last recipient within limit: %v", err)
	}
	zero := int64(0)
	h.st.SetUserSendLimits(ctx, h.bob.ID, nil, &zero)
	_, err := h.submit(submit.Submission{Kind: submit.KindUser, UserID: h.bob.ID, MailFrom: "bob@example.test", Rcpts: []string{"x@remote.test"}},
		simpleMsg("bob@example.test", "x@remote.test", "p"))
	if !errors.As(err, &le) || le.Limit != "day" || le.Max != 0 {
		t.Errorf("blocked sender: %v", err)
	}

	// Forwards keep SRS senders and rewrite plain ones to the forwarding address.
	// (Forwards for alice are charged to her send bucket: lift the limit first.)
	if err := h.st.SetUserSendLimits(ctx, h.alice.ID, nil, nil); err != nil {
		t.Fatal(err)
	}
	rec, err := h.submit(submit.Submission{Kind: submit.KindForward, MailFrom: "someone@far.test", ForwardedFor: "team@example.test",
		Rcpts: []string{"f@remote.test"}}, simpleMsg("someone@far.test", "team@example.test", "fwd"))
	if err != nil {
		t.Fatal(err)
	}
	rec2, err := h.submit(submit.Submission{Kind: submit.KindForward, MailFrom: "SRS0=abc=XY=far.test=someone@example.test", ForwardedFor: "alice@example.test",
		Rcpts: []string{"g@remote.test"}}, simpleMsg("someone@far.test", "alice@example.test", "fwd2"))
	if err != nil {
		t.Fatal(err)
	}
	var f1, f2 string
	h.st.Reader().QueryRow(`SELECT mail_from FROM outbound_messages WHERE id = ?`, rec.ID).Scan(&f1)
	h.st.Reader().QueryRow(`SELECT mail_from FROM outbound_messages WHERE id = ?`, rec2.ID).Scan(&f2)
	if f1 != "team@example.test" || f2 != "SRS0=abc=XY=far.test=someone@example.test" {
		t.Errorf("forward senders %q %q", f1, f2)
	}
	// Once the rules' SRS secret exists, alias forwards are SRS-rewritten.
	if err := h.st.SetSetting(ctx, "rules.srs_secret", "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	rec3, err := h.submit(submit.Submission{Kind: submit.KindForward, MailFrom: "someone@far.test", ForwardedFor: "team@example.test",
		Rcpts: []string{"h@remote.test"}}, simpleMsg("someone@far.test", "team@example.test", "fwd3"))
	if err != nil {
		t.Fatal(err)
	}
	var f3 string
	h.st.Reader().QueryRow(`SELECT mail_from FROM outbound_messages WHERE id = ?`, rec3.ID).Scan(&f3)
	if !strings.HasPrefix(f3, "SRS0=") || !strings.HasSuffix(f3, "=far.test=someone@example.test") {
		t.Errorf("SRS forward sender %q", f3)
	}
}

func TestSubmissionServer(t *testing.T) {
	h := setup(t, nil)
	sub := h.env.App.Addr("submission")
	subs := h.env.App.Addr("submissions")
	if sub == "" || subs == "" {
		t.Fatal("submission listeners not running")
	}
	code := func(err error) int {
		var se *smtp.SMTPError
		if errors.As(err, &se) {
			return se.Code
		}
		if err != nil {
			return -1
		}
		return 250
	}

	// Plaintext: no AUTH before STARTTLS, no MAIL without AUTH.
	c, err := smtp.Dial(sub)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Auth(sasl.NewPlainClient("", "alice@example.test", pw)); err == nil {
		t.Error("AUTH accepted on a plaintext connection")
	}
	if err := c.Mail("alice@example.test", nil); code(err) != 530 {
		t.Errorf("MAIL without AUTH: %v", err)
	}
	c.Close()

	dial := func() *smtp.Client {
		c, err := smtp.DialStartTLS(sub, h.env.TLSClientConfig())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	c = dial()
	if err := c.Mail("alice@example.test", nil); code(err) != 530 {
		t.Errorf("MAIL without AUTH over TLS: %v", err)
	}
	if err := c.Auth(sasl.NewPlainClient("", "alice@example.test", "wrong password")); code(err) != 535 {
		t.Errorf("bad password: %v", err)
	}
	c = dial()
	if err := c.Auth(sasl.NewPlainClient("", "alice@example.test", pw)); err != nil {
		t.Fatalf("AUTH PLAIN: %v", err)
	}
	if err := c.Mail("bob@example.test", nil); code(err) != 553 {
		t.Errorf("foreign MAIL FROM: %v", err)
	}
	if err := c.Mail("alice@example.test", nil); err != nil {
		t.Fatal(err)
	}
	c.Rcpt("x@remote.test", nil)
	w, _ := c.Data()
	io.WriteString(w, simpleMsg("bob@example.test", "x@remote.test", "spoof"))
	if err := w.Close(); code(err) != 550 {
		t.Errorf("foreign From header: %v", err)
	}
	if err := c.SendMail("alice@example.test", []string{"bob@example.test"}, strings.NewReader(simpleMsg("alice@example.test", "bob@example.test", "via 587"))); err != nil {
		t.Fatalf("send via 587: %v", err)
	}
	waitFor(t, "submitted mail in bob's inbox", func() bool {
		for _, m := range h.inbox(h.bob) {
			if m.Subject == "via 587" {
				return true
			}
		}
		return false
	})

	// 465 with implicit TLS, AUTH LOGIN and an app password.
	plain, _, err := h.env.App.Auth.CreateAppPassword(context.Background(), h.alice.ID, "phone")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := smtp.DialTLS(subs, h.env.TLSClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if err := c2.Auth(sasl.NewLoginClient("alice@example.test", plain)); err != nil {
		t.Fatalf("AUTH LOGIN with app password: %v", err)
	}
	if err := c2.SendMail("alice@example.test", []string{"y@remote.test"}, strings.NewReader(simpleMsg("alice@example.test", "y@remote.test", "via 465"))); err != nil {
		t.Fatalf("send via 465: %v", err)
	}
	waitFor(t, "remote delivery from 465", func() bool { return len(h.mx.received()) == 1 })
}

func TestAdminAPIAndFlags(t *testing.T) {
	h := setup(t, nil, apptest.WithEnv("UPLANCEMAIL_OUTBOUND_BOUNCE_MIN", "2"), apptest.WithEnv("UPLANCEMAIL_OUTBOUND_HOLD_FLAGGED", "true"))
	h.env.Admin("root@example.test", pw)
	rec, err := h.userSubmit("alice@example.test", []string{"perm1@remote.test", "perm2@remote.test", "temp@remote.test"},
		simpleMsg("alice@example.test", "x@remote.test", "bad list"))
	if err != nil {
		t.Fatal(err)
	}
	h.waitRcpt(rec.ID, "temp@remote.test", func(s rcptState) bool { return s.attempts > 0 })
	waitFor(t, "flag", func() bool {
		return h.count(`SELECT count(*) FROM outbound_flags WHERE user_id = ? AND cleared_at = 0`, h.alice.ID) == 1
	})
	// The account is told too, once, with the numbers and that its mail is held.
	if n := h.count(`SELECT count(*) FROM notices_items WHERE user_id = ? AND kind = 'bounce_flagged'`, h.alice.ID); n != 1 {
		t.Errorf("bounce notices = %d, want 1", n)
	}
	var body string
	h.env.App.Store.Reader().QueryRowContext(context.Background(), `SELECT body FROM notices_items WHERE user_id = ? AND kind = 'bounce_flagged'`, h.alice.ID).Scan(&body)
	if !strings.Contains(body, "Prüfung") || !strings.Contains(body, "{base}/settings/security") {
		t.Errorf("bounce notice body: %s", body)
	}
	var le *submit.LimitError
	if _, err := h.userSubmit("alice@example.test", []string{"z@remote.test"}, simpleMsg("alice@example.test", "z@remote.test", "x")); !errors.As(err, &le) {
		t.Errorf("flagged user must be held: %v", err)
	}

	admin := h.env.Login("root@example.test", pw)
	var page struct {
		Items []MessageDTO
	}
	if s := admin.Get("/api/admin/outbound/queue?status=queued&domain=remote.test&sender=alice", &page); s != 200 || len(page.Items) != 1 || page.Items[0].ID != rec.ID {
		t.Fatalf("list: %d %+v", s, page)
	}
	if !strings.Contains(page.Items[0].RcptDomains, "remote.test (3)") {
		t.Errorf("rcptDomains: %q", page.Items[0].RcptDomains)
	}
	var raw map[string]any
	if admin.Get(fmt.Sprintf("/api/admin/outbound/queue/%d", rec.ID), &raw); strings.Contains(fmt.Sprint(raw), "subject") {
		t.Errorf("queue detail exposes a subject: %v", raw)
	}
	var detail struct {
		Message    MessageDTO
		Recipients []RcptDTO
	}
	if s := admin.Get(fmt.Sprintf("/api/admin/outbound/queue/%d", rec.ID), &detail); s != 200 || len(detail.Recipients) != 3 || detail.Message.Status != "queued" {
		t.Fatalf("detail: %d %+v", s, detail)
	}
	for _, r := range detail.Recipients {
		if strings.Contains(r.Rcpt, "@") && !strings.HasPrefix(r.Rcpt, "…@") {
			t.Errorf("recipient address in admin queue detail: %+v", r)
		}
		if r.Status == "queued" && r.Attempts > 0 && (r.LastError == "" || r.NextAttemptAt == nil) {
			t.Errorf("deferred recipient detail: %+v", r)
		}
	}
	if s := admin.Post(fmt.Sprintf("/api/admin/outbound/queue/%d/retry", rec.ID), nil, nil); s != 204 {
		t.Errorf("retry: %d", s)
	}
	h.waitRcpt(rec.ID, "temp@remote.test", func(s rcptState) bool { return s.attempts >= 2 })
	var stats struct {
		Days []DayStats
	}
	if s := admin.Get("/api/admin/outbound/stats?days=3", &stats); s != 200 || len(stats.Days) != 3 || stats.Days[2].Failed != 2 || stats.Days[2].Submitted < 3 {
		t.Errorf("stats: %d %+v", s, stats)
	}
	var flags struct{ Items []FlagDTO }
	if s := admin.Get("/api/admin/outbound/flags", &flags); s != 200 || len(flags.Items) != 1 || flags.Items[0].Email != "alice@example.test" {
		t.Errorf("flags: %d %+v", s, flags)
	}

	user := h.env.Login("alice@example.test", pw)
	var fails struct{ Items []FailureDTO }
	if s := user.Get("/api/outbound/failures", &fails); s != 200 || len(fails.Items) != 3 {
		t.Errorf("user failures: %d %+v", s, fails)
	}
	if s := user.Get("/api/admin/outbound/queue", nil); s != 403 {
		t.Errorf("queue as user: %d", s)
	}

	if s := admin.Delete(fmt.Sprintf("/api/admin/outbound/queue/%d", rec.ID)); s != 204 {
		t.Errorf("delete: %d", s)
	}
	if n := h.count(`SELECT count(*) FROM outbound_rcpts WHERE message_id = ?`, rec.ID); n != 0 {
		t.Errorf("rcpts left after delete: %d", n)
	}
	if s := admin.Delete(fmt.Sprintf("/api/admin/outbound/flags/%d", h.alice.ID)); s != 204 {
		t.Errorf("clear flag: %d", s)
	}
	if _, err := h.userSubmit("alice@example.test", []string{"z@remote.test"}, simpleMsg("alice@example.test", "z@remote.test", "x")); err != nil {
		t.Errorf("after clearing the flag: %v", err)
	}
}

func TestOfflineKeepsRemoteQueued(t *testing.T) {
	h := setup(t, nil)
	h.q.setNet(netDeps{})
	rec, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, simpleMsg("alice@example.test", "x@remote.test", "offline"))
	if err != nil {
		t.Fatal(err)
	}
	s := h.waitRcpt(rec.ID, "x@remote.test", func(s rcptState) bool { return s.attempts > 0 })
	if s.status != "queued" || len(h.mx.received()) != 0 {
		t.Errorf("offline: %+v", s)
	}
}

// SubmitTx joins the caller's transaction: a rollback leaves nothing.
func TestSubmitTxRollback(t *testing.T) {
	h := setup(t, nil)
	p := h.prepare(simpleMsg("alice@example.test", "x@remote.test", "tx"))
	boom := errors.New("boom")
	err := h.st.Write(context.Background(), func(tx *store.Tx) error {
		if _, err := h.env.App.Outbound.SubmitTx(context.Background(), tx, submit.Submission{Kind: submit.KindSystem, MailFrom: "",
			Rcpts: []string{"x@remote.test"}, Message: p}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if n := h.count(`SELECT count(*) FROM outbound_messages`); n != 0 {
		t.Errorf("rolled back submission left %d rows", n)
	}
}
