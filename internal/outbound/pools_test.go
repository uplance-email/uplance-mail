package outbound

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"

	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/dkimkeys"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/outbound/sendpool"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// ---------------------------------------------------------------- pool fakes

// countingDialer is the main path's dialer: it counts its connections.
type countingDialer struct {
	mu   sync.Mutex
	n    int
	addr string
}

func (d *countingDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	d.mu.Lock()
	d.n++
	d.mu.Unlock()
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", d.addr)
}

func (d *countingDialer) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.n
}

// sourceDialers records the source address of every pool connection and
// connects it to the fake MX.
type sourceDialers struct {
	mu   sync.Mutex
	srcs []string
	addr string
}

func (s *sourceDialers) from(src net.IP) Dialer { return boundDialer{s, src} }

func (s *sourceDialers) list() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.srcs...)
}

type boundDialer struct {
	s   *sourceDialers
	src net.IP
}

func (b boundDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	if network != "tcp4" {
		return nil, errors.New("pool mail must use IPv4, got " + network)
	}
	b.s.mu.Lock()
	b.s.srcs = append(b.s.srcs, b.src.String())
	b.s.mu.Unlock()
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", b.s.addr)
}

type poolHarness struct {
	*harness
	main    *countingDialer
	pool    *sourceDialers
	news    *store.Domain // alice's own domain
	newsTXT string
}

const testPools = "bulk=192.0.2.57/out1.example.net;192.0.2.58/out2.example.net"

func poolSetup(t *testing.T, opts ...apptest.Option) *poolHarness {
	t.Helper()
	base := []apptest.Option{
		apptest.WithEnv(sendpool.Env, testPools),
		apptest.WithConfig(func(c *config.Config) { c.PublicURL = "https://mail.example.test" }),
	}
	h := setup(t, nil, append(base, opts...)...)
	ctx := context.Background()
	d, err := h.st.CreateDomain(ctx, store.CreateDomainParams{Name: "news.example", Kind: store.DomainUser, OwnerUserID: h.alice.ID, Verified: true})
	if err != nil {
		t.Fatal(err)
	}
	key, err := dkimkeys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.st.SetDomainDKIM(ctx, d.ID, "nl1", key); err != nil {
		t.Fatal(err)
	}
	p := &poolHarness{harness: h, news: d, main: &countingDialer{addr: h.mx.addr}, pool: &sourceDialers{addr: h.mx.addr}}
	if p.newsTXT, err = dkimkeys.TXTRecord(key); err != nil {
		t.Fatal(err)
	}
	h.q.setNet(netDeps{resolver: h.res, dialer: p.main, fetcher: fakeFetcher{}, allowPrivate: true, dialFrom: p.pool.from})
	return p
}

func (p *poolHarness) setPool(userID int64, pool string) {
	p.t.Helper()
	if err := p.st.SetUserSendPool(context.Background(), userID, &pool); err != nil {
		p.t.Fatal(err)
	}
}

func (p *poolHarness) msgPool(id int64) (pool string, unsub bool) {
	p.t.Helper()
	if err := p.st.Reader().QueryRow(`SELECT pool, unsub FROM outbound_messages WHERE id = ?`, id).Scan(&pool, &unsub); err != nil {
		p.t.Fatal(err)
	}
	return pool, unsub
}

// newsMsg is bulk mail marked as such (Precedence: bulk), without a
// List-Unsubscribe of its own.
func newsMsg(from, to string) string {
	return "From: News <" + from + ">\r\nTo: " + to + "\r\nSubject: Our November letter\r\nPrecedence: bulk\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: text/plain\r\n\r\nHello, here is what happened this month.\r\n"
}

// personalMsg is a 1:1 message (no bulk marker).
func personalMsg(from, to string) string {
	return "From: Support <" + from + ">\r\nTo: " + to + "\r\nSubject: Re: your order\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: text/plain\r\n\r\nThanks, it ships tomorrow.\r\n"
}

// ---------------------------------------------------------------- tests

func TestWarmupCap(t *testing.T) {
	o := Options{WarmupStart: 200, WarmupFactor: 1.5, WarmupTarget: 20000}
	for day, want := range map[int]int64{0: 200, 1: 300, 2: 450, 3: 675, 6: 2278, 11: 17299, 12: 20000, 40: 20000} {
		if got := o.warmupCap(day); got != want {
			t.Errorf("warmupCap(%d) = %d, want %d", day, got, want)
		}
	}
	now := time.Date(2026, 11, 27, 23, 50, 0, 0, time.UTC)
	for i := 0; i < 100; i++ {
		w := nextWindow(now)
		if w.Before(time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)) || !w.Before(time.Date(2026, 11, 28, 0, 15, 0, 0, time.UTC)) {
			t.Fatalf("nextWindow = %v", w)
		}
	}
}

// Pool mail only for the pool's accounts and only from their own domains;
// platform domains always leave through the main address.
func TestPoolSelection(t *testing.T) {
	p := poolSetup(t)
	ctx := context.Background()
	p.setPool(p.alice.ID, "bulk")
	submitFrom := func(userID int64, from, headerFrom string) int64 {
		t.Helper()
		rec, err := p.submit(submit.Submission{Kind: submit.KindUser, UserID: userID, MailFrom: from, Rcpts: []string{"x@remote.test"}, Source: "test"},
			newsMsg(headerFrom, "x@remote.test"))
		if err != nil {
			t.Fatalf("submit from %s: %v", from, err)
		}
		return rec.ID
	}
	for _, c := range []struct {
		user           int64
		from, header   string
		pool           string
		why            string
		unsubWithLinks bool
	}{
		{p.alice.ID, "letter@news.example", "letter@news.example", "bulk", "own domain", true},
		{p.alice.ID, "alice@example.test", "alice@example.test", "", "platform domain", false},
		{p.alice.ID, "letter@news.example", "alice@example.test", "", "From on a platform domain", false},
		{p.alice.ID, "alice@example.test", "letter@news.example", "", "envelope on a platform domain", false},
		{p.bob.ID, "bob@example.test", "bob@example.test", "", "no pool", false},
	} {
		id := submitFrom(c.user, c.from, c.header)
		if pool, unsub := p.msgPool(id); pool != c.pool || unsub != c.unsubWithLinks {
			t.Errorf("%s: pool %q unsub %v, want %q %v", c.why, pool, unsub, c.pool, c.unsubWithLinks)
		}
	}

	// A mailbox on alice's domain follows its owner (the paying account)...
	staff := p.env.User("staff@news.example", pw)
	if pool, _ := p.msgPool(submitFrom(staff.ID, "staff@news.example", "staff@news.example")); pool != "bulk" {
		t.Errorf("mailbox of the domain owner: pool %q", pool)
	}
	// ...unless it has its own setting ("" = the main address).
	p.setPool(staff.ID, "")
	if pool, _ := p.msgPool(submitFrom(staff.ID, "staff@news.example", "staff@news.example")); pool != "" {
		t.Errorf("mailbox with its own main-address setting: pool %q", pool)
	}

	// A tier's pool applies to its users; a user's "" beats it.
	tier := &store.Tier{Name: "bulk-plan", SendPerHour: -1, SendPerDay: -1, MaxRcpts: -1, MaxDomains: -1, MaxAliases: -1}
	if err := p.st.SaveTier(ctx, tier); err != nil {
		t.Fatal(err)
	}
	if err := p.st.SetTierSendPool(ctx, tier.ID, "bulk"); err != nil {
		t.Fatal(err)
	}
	if err := p.st.SetUserTier(ctx, p.bob.ID, tier.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.st.CreateDomain(ctx, store.CreateDomainParams{Name: "bob.example", Kind: store.DomainUser, OwnerUserID: p.bob.ID, Verified: true}); err != nil {
		t.Fatal(err)
	}
	if pool, _ := p.msgPool(submitFrom(p.bob.ID, "bob@bob.example", "bob@bob.example")); pool != "bulk" {
		t.Errorf("tier pool: %q", pool)
	}
	if pool, _ := p.msgPool(submitFrom(p.bob.ID, "bob@example.test", "bob@example.test")); pool != "" {
		t.Errorf("tier pool on a platform domain: %q", pool)
	}
	p.setPool(p.bob.ID, "")
	if pool, _ := p.msgPool(submitFrom(p.bob.ID, "bob@bob.example", "bob@bob.example")); pool != "" {
		t.Errorf("user override of the tier pool: %q", pool)
	}

	// An unverified own domain is no customer domain yet.
	if _, err := p.st.CreateDomain(ctx, store.CreateDomainParams{Name: "pending.example", Kind: store.DomainUser, OwnerUserID: p.alice.ID}); err != nil {
		t.Fatal(err)
	}
	pol, err := p.st.SendPolicy(ctx, p.alice.ID)
	if err != nil || pol.Pool != "bulk" || pol.UserPool == nil || pol.TierPool != "" {
		t.Fatalf("SendPolicy = %+v %v", pol, err)
	}
	if got, err := p.q.choosePool(ctx, p.alice.ID, p.alice.ID, "x@pending.example", &mailmsg.Meta{}, nil, 100); err != nil || got != "" {
		t.Errorf("unverified domain: %q %v", got, err)
	}

	// Personal mail from the pool domain keeps the main address: no
	// unsubscribe link, normal limits; 20+ recipients count as bulk.
	rec, err := p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "support@news.example",
		Rcpts: []string{"buyer@remote.test"}, Source: "test"}, personalMsg("support@news.example", "buyer@remote.test"))
	if err != nil {
		t.Fatal(err)
	}
	if pool, unsub := p.msgPool(rec.ID); pool != "" || unsub {
		t.Errorf("personal mail: pool %q unsub %v", pool, unsub)
	}
	var many []string
	for i := 0; i < 20; i++ {
		many = append(many, "r"+strconv.Itoa(i)+"@remote.test")
	}
	rec, err = p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "support@news.example",
		Rcpts: many, Source: "test"}, personalMsg("support@news.example", "list@news.example"))
	if err != nil {
		t.Fatal(err)
	}
	if pool, _ := p.msgPool(rec.ID); pool != "bulk" {
		t.Errorf("20 recipients: pool %q", pool)
	}
	for _, hdr := range []string{"List-Unsubscribe: <mailto:x@news.example>", "List-Id: <news.news.example>", "Precedence: list"} {
		raw := strings.Replace(personalMsg("support@news.example", "x@remote.test"), "MIME-Version", hdr+"\r\nMIME-Version", 1)
		rec, err := p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "support@news.example",
			Rcpts: []string{"x@remote.test"}, Source: "test"}, raw)
		if err != nil {
			t.Fatal(err)
		}
		if pool, _ := p.msgPool(rec.ID); pool != "bulk" {
			t.Errorf("%s: pool %q", hdr, pool)
		}
	}

	// A pool account that may send as an address on someone else's
	// domain (an alias there) never uses its pool for it.
	carol := p.env.User("carol@example.test", pw)
	p.setPool(carol.ID, "bulk")
	if _, err := p.st.CreateAddress(ctx, store.CreateAddressParams{DomainID: p.news.ID, LocalPart: "carol", Kind: store.AddressAlias, UserID: carol.ID}); err != nil {
		t.Fatal(err)
	}
	if pool, _ := p.msgPool(submitFrom(carol.ID, "carol@news.example", "carol@news.example")); pool != "" {
		t.Errorf("domain of another owner: pool %q", pool)
	}
}

// Pool mail leaves from the pool's active address with its EHLO name, one
// copy per recipient with a signed one-click unsubscribe link; the main
// path keeps its own dialer and name.
func TestPoolDeliveryBindsSourceAndHelo(t *testing.T) {
	p := poolSetup(t)
	p.setPool(p.alice.ID, "bulk")

	rec, err := p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "letter@news.example",
		Rcpts: []string{"a@remote.test", "b@remote.test"}, Source: "test"}, newsMsg("letter@news.example", "list@news.example"))
	if err != nil {
		t.Fatal(err)
	}
	p.waitRcpt(rec.ID, "a@remote.test", func(s rcptState) bool { return s.status == "delivered" })
	p.waitRcpt(rec.ID, "b@remote.test", func(s rcptState) bool { return s.status == "delivered" })
	got := p.mx.received()
	if len(got) != 2 {
		t.Fatalf("%d transactions, want one per recipient", len(got))
	}
	tokens := map[string]bool{}
	for _, m := range got {
		if m.helo != "out1.example.net" || len(m.rcpts) != 1 {
			t.Errorf("helo %q rcpts %v", m.helo, m.rcpts)
		}
		data := string(m.data)
		lu := headerValue(data, "List-Unsubscribe")
		if !strings.HasPrefix(lu, "<https://mail.example.test/u/") || headerValue(data, "List-Unsubscribe-Post") != "List-Unsubscribe=One-Click" {
			t.Fatalf("unsubscribe headers: %q / %q", lu, headerValue(data, "List-Unsubscribe-Post"))
		}
		if strings.Contains(lu, "remote.test") {
			t.Error("the link carries the address")
		}
		tokens[lu] = true
		vs, err := dkim.VerifyWithOptions(bytes.NewReader(m.data), &dkim.VerifyOptions{LookupTXT: func(name string) ([]string, error) {
			if name == "nl1._domainkey.news.example" {
				return []string{p.newsTXT}, nil
			}
			return nil, notFound(name)
		}})
		if err != nil || len(vs) != 1 || vs[0].Err != nil || vs[0].Domain != "news.example" {
			t.Fatalf("DKIM: %v %+v", err, vs)
		}
		if sig := headerValue(data, "DKIM-Signature"); !strings.Contains(strings.ToLower(sig), "list-unsubscribe") {
			t.Errorf("List-Unsubscribe not signed: %s", sig)
		}
	}
	if len(tokens) != 2 {
		t.Error("both copies carry the same link")
	}
	if srcs := p.pool.list(); len(srcs) != 2 || srcs[0] != "192.0.2.57" || srcs[1] != "192.0.2.57" {
		t.Errorf("pool sources %v", srcs)
	}
	if n := p.main.count(); n != 0 {
		t.Errorf("pool mail used the main dialer %d times", n)
	}
	var sent int
	p.st.Reader().QueryRow(`SELECT sent FROM outbound_pool_daily WHERE host = 'out1.example.net' AND day = ?`, utcDay(time.Now())).Scan(&sent)
	if sent != 2 {
		t.Errorf("warm-up count %d, want 2", sent)
	}

	// A message with its own List-Unsubscribe keeps it and goes in one transaction.
	own := "From: letter@news.example\r\nTo: list@news.example\r\nSubject: x\r\nList-Unsubscribe: <mailto:off@news.example>\r\n\r\nhi\r\n"
	rec, err = p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "letter@news.example",
		Rcpts: []string{"c@remote.test", "d@remote.test"}, Source: "test"}, own)
	if err != nil {
		t.Fatal(err)
	}
	p.waitRcpt(rec.ID, "d@remote.test", func(s rcptState) bool { return s.status == "delivered" })
	if last := p.mx.received()[2]; len(last.rcpts) != 2 || headerValue(string(last.data), "List-Unsubscribe") != "<mailto:off@news.example>" ||
		strings.Contains(string(last.data), "/u/") {
		t.Errorf("own List-Unsubscribe: rcpts %v", last.rcpts)
	}

	// The main path: our host name, the main dialer, no pool address.
	rec, err = p.userSubmit("alice@example.test", []string{"e@remote.test"}, simpleMsg("alice@example.test", "e@remote.test", "private"))
	if err != nil {
		t.Fatal(err)
	}
	p.waitRcpt(rec.ID, "e@remote.test", func(s rcptState) bool { return s.status == "delivered" })
	all := p.mx.received()
	if last := all[len(all)-1]; last.helo != "mail.test" || headerValue(string(last.data), "List-Unsubscribe") != "" {
		t.Errorf("main path: helo %q", last.helo)
	}
	if p.main.count() != 1 || len(p.pool.list()) != 3 {
		t.Errorf("main dials %d, pool dials %d", p.main.count(), len(p.pool.list()))
	}

	// An admin switches the pool to its reserve address (audited).
	p.env.Admin("root@example.test", pw)
	admin := p.env.Login("root@example.test", pw)
	var pools PoolsDTO
	if s := admin.Put("/api/admin/outbound/pools/bulk/active", map[string]string{"host": "out2.example.net"}, &pools); s != 200 {
		t.Fatalf("switch: HTTP %d", s)
	}
	if len(pools.Pools) != 1 || !pools.Pools[0].Addrs[1].Active || pools.Pools[0].Addrs[0].Active || pools.Pools[0].Addrs[0].Today != 4 {
		t.Fatalf("pools after the switch: %+v", pools)
	}
	if s := admin.Put("/api/admin/outbound/pools/bulk/active", map[string]string{"host": "mail.test"}, nil); s != 422 {
		t.Errorf("foreign host: HTTP %d", s)
	}
	if s := admin.Put("/api/admin/outbound/pools/nope/active", map[string]string{"host": "out2.example.net"}, nil); s != 404 {
		t.Errorf("unknown pool: HTTP %d", s)
	}
	var n int
	p.st.Reader().QueryRow(`SELECT count(*) FROM audit_log WHERE action = 'outbound.pool.switch'`).Scan(&n)
	if n != 1 {
		t.Errorf("%d audit entries", n)
	}
	rec, err = p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "letter@news.example",
		Rcpts: []string{"f@remote.test"}, Source: "test"}, newsMsg("letter@news.example", "f@remote.test"))
	if err != nil {
		t.Fatal(err)
	}
	p.waitRcpt(rec.ID, "f@remote.test", func(s rcptState) bool { return s.status == "delivered" })
	all = p.mx.received()
	if srcs := p.pool.list(); srcs[len(srcs)-1] != "192.0.2.58" || all[len(all)-1].helo != "out2.example.net" {
		t.Errorf("after the switch: source %v helo %q", srcs, all[len(all)-1].helo)
	}

	// Moderators and customers do not run the pools.
	mod := p.env.User("mod@example.test", pw)
	if _, err := p.st.SetStaffRole(context.Background(), mod.ID, store.RoleModerator); err != nil {
		t.Fatal(err)
	}
	if s := p.env.Login("mod@example.test", pw).Get("/api/admin/outbound/pools", nil); s != 403 {
		t.Errorf("moderator: HTTP %d", s)
	}
	if s := p.env.Login("bob@example.test", pw).Put("/api/admin/outbound/pools/bulk/active", map[string]string{"host": "out1.example.net"}, nil); s != 403 {
		t.Errorf("customer: HTTP %d", s)
	}
}

// Over the warm-up cap pool mail waits for the next UTC day: no attempt,
// no bounce, and the wait does not count toward giving up. Mail to our own
// domains and the main address's mail still go.
func TestPoolWarmupDefers(t *testing.T) {
	p := poolSetup(t, apptest.WithEnv("UPLANCEMAIL_OUTBOUND_POOL_WARMUP_START", "2"),
		apptest.WithEnv("UPLANCEMAIL_OUTBOUND_POOL_WARMUP_TARGET", "5"))
	p.setPool(p.alice.ID, "bulk")
	ctx := context.Background()

	rec, err := p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "letter@news.example",
		Rcpts: []string{"a@remote.test", "b@remote.test", "c@remote.test", "bob@example.test"}, Source: "test"},
		newsMsg("letter@news.example", "list@news.example"))
	if err != nil {
		t.Fatal(err)
	}
	p.waitRcpt(rec.ID, "bob@example.test", func(s rcptState) bool { return s.status == "delivered" })
	tomorrow := time.Now().UTC().Truncate(24 * time.Hour).Add(24 * time.Hour).UnixMilli()
	waitFor(t, "two sent, one held", func() bool {
		delivered, held := 0, 0
		for _, r := range []string{"a@remote.test", "b@remote.test", "c@remote.test"} {
			s := p.rcpt(rec.ID, r)
			switch {
			case s.status == "delivered":
				delivered++
			case s.status == "queued" && s.next >= tomorrow && s.attempts == 0 && strings.Contains(s.lastError, "warm-up"):
				held++
			}
		}
		return delivered == 2 && held == 1
	})
	var wait int64
	p.st.Reader().QueryRow(`SELECT max(wait_ms) FROM outbound_rcpts WHERE message_id = ?`, rec.ID).Scan(&wait)
	if wait <= 0 {
		t.Errorf("wait_ms = %d", wait)
	}
	w, err := p.q.warmupOf(ctx, p.st.Reader(), "out1.example.net", time.Now())
	if err != nil || w.Sent != 2 || w.Cap != 2 || w.Day != 0 {
		t.Fatalf("warm-up state %+v %v", w, err)
	}

	// Cap used up: new pool mail is held back by the scan itself.
	rec2, err := p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "letter@news.example",
		Rcpts: []string{"d@remote.test"}, Source: "test"}, newsMsg("letter@news.example", "d@remote.test"))
	if err != nil {
		t.Fatal(err)
	}
	p.waitRcpt(rec2.ID, "d@remote.test", func(s rcptState) bool { return s.next >= tomorrow && s.attempts == 0 })
	// The main address is not limited by it.
	rec3, err := p.userSubmit("alice@example.test", []string{"e@remote.test"}, simpleMsg("alice@example.test", "e@remote.test", "private"))
	if err != nil {
		t.Fatal(err)
	}
	p.waitRcpt(rec3.ID, "e@remote.test", func(s rcptState) bool { return s.status == "delivered" })

	// Earlier sending days raise the cap, but only days that sent at least
	// half of their cap: caps 2, 3, 4 (2 × 1.5^n) for days that sent 1
	// (counts: 2×1 ≥ 2), 1 (no: 2 < 3), 2 (counts: 4 ≥ 3), 1 (no: 2 < 4).
	setDays := func(host string, sents ...int) {
		t.Helper()
		err := p.st.Write(ctx, func(tx *store.Tx) error {
			for i, n := range sents {
				if _, err := tx.ExecContext(ctx, `INSERT INTO outbound_pool_daily (host, day, sent) VALUES (?, ?, ?)`,
					host, utcDay(time.Now().AddDate(0, 0, i-len(sents))), n); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	setDays("out2.example.net", 1, 1, 2, 1)
	if w, _ := p.q.warmupOf(ctx, p.st.Reader(), "out2.example.net", time.Now()); w.Day != 2 || w.Cap != 4 || w.First == "" {
		t.Errorf("out2 state %+v", w)
	}
	// Trickling one recipient a day never ramps up.
	setDays("trickle.example.net", 1, 1, 1, 1, 1, 1, 1, 1, 1, 1)
	opts := Options{WarmupStart: 200, WarmupFactor: 1.5, WarmupTarget: 20000}
	q := &Queue{opts: opts}
	if w, _ := q.warmupOf(ctx, p.st.Reader(), "trickle.example.net", time.Now()); w.Day != 0 || w.Cap != 200 {
		t.Errorf("trickle state %+v", w)
	}

	// A warm-up does not last: after more than 30 days without sends it
	// starts over, both for an address dormant until today and for the
	// days that follow a gap.
	at := func(host string, daysAgo, sent int) {
		t.Helper()
		if err := p.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO outbound_pool_daily (host, day, sent) VALUES (?, ?, ?)`,
				host, utcDay(time.Now().AddDate(0, 0, -daysAgo)), sent)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	for d := 50; d > 40; d-- {
		at("dormant.example.net", d, 20000)
	}
	if w, _ := q.warmupOf(ctx, p.st.Reader(), "dormant.example.net", time.Now()); w.Day != 0 || w.Cap != 200 || w.First != "" {
		t.Errorf("dormant state %+v", w)
	}
	for d := 80; d > 70; d-- {
		at("gap.example.net", d, 20000)
	}
	at("gap.example.net", 2, 200)
	at("gap.example.net", 1, 300)
	if w, _ := q.warmupOf(ctx, p.st.Reader(), "gap.example.net", time.Now()); w.Day != 2 || w.Cap != 450 ||
		w.First != utcDay(time.Now().AddDate(0, 0, -2)) {
		t.Errorf("after a gap %+v", w)
	}
	// Within the gap the warm-up holds.
	for d := 25; d > 20; d-- {
		at("pause.example.net", d, 20000)
	}
	if w, _ := q.warmupOf(ctx, p.st.Reader(), "pause.example.net", time.Now()); w.Day != 5 {
		t.Errorf("short pause %+v", w)
	}
}

// Time held back by the warm-up cap extends the give-up deadline: a
// temporary failure after a long wait is retried, not bounced.
func TestPoolWaitExtendsDeadline(t *testing.T) {
	p := poolSetup(t, apptest.WithEnv("UPLANCEMAIL_OUTBOUND_MAX_AGE", "2h"), apptest.WithEnv("UPLANCEMAIL_OUTBOUND_RETRY_MIN", "1ms"))
	p.setPool(p.alice.ID, "bulk")
	ctx := context.Background()
	old := time.Now().Add(-3 * time.Hour).UnixMilli()
	// The rows are queued and backdated in one transaction. Backdating after
	// Submit raced the queue: an attempt could read wait_ms while it was
	// still 0 (scan) and created_at once it was already old (loadMessage),
	// and give up on a recipient whose wait would have extended its deadline.
	send := func(rcpt string, wait time.Duration) int64 {
		t.Helper()
		msg := p.prepare(newsMsg("letter@news.example", rcpt))
		var rec submit.Receipt
		err := p.st.Write(ctx, func(tx *store.Tx) error {
			var err error
			rec, err = p.q.SubmitTx(ctx, tx, submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "letter@news.example",
				Rcpts: []string{rcpt}, Source: "test", Message: msg})
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE outbound_messages SET created_at = ? WHERE id = ?`, old, rec.ID); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `UPDATE outbound_rcpts SET wait_ms = ? WHERE message_id = ?`, wait.Milliseconds(), rec.ID)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		p.q.Wake()
		return rec.ID
	}
	held := send("temp1@remote.test", 24*time.Hour)
	plain := send("temp2@remote.test", 0)
	p.waitRcpt(plain, "temp2@remote.test", func(s rcptState) bool { return s.status == "failed" && s.lastStatus == "4.4.7" })
	// Several attempts after the backdating, and still queued.
	s := p.waitRcpt(held, "temp1@remote.test", func(s rcptState) bool { return s.attempts >= 4 || s.status != "queued" })
	if s.status != "queued" {
		t.Fatalf("waited recipient: %+v", s)
	}
}

// A pool that is assigned but not configured never falls back to the main
// address: its mail waits with a temporary failure.
func TestPoolNotConfiguredWaits(t *testing.T) {
	p := poolSetup(t)
	p.setPool(p.alice.ID, "ghost")
	rec, err := p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "letter@news.example",
		Rcpts: []string{"a@remote.test"}, Source: "test"}, newsMsg("letter@news.example", "a@remote.test"))
	if err != nil {
		t.Fatal(err)
	}
	s := p.waitRcpt(rec.ID, "a@remote.test", func(s rcptState) bool { return s.attempts >= 1 })
	if s.status != "queued" || !strings.Contains(s.lastError, "not configured") {
		t.Fatalf("recipient %+v", s)
	}
	if p.main.count() != 0 || len(p.pool.list()) != 0 || len(p.mx.received()) != 0 {
		t.Fatal("mail of an unconfigured pool was sent")
	}
}

// Pool mail has its own slots: with every pool slot taken, the main
// address's mail still goes.
func TestPoolSlotsAreSeparate(t *testing.T) {
	q := &Queue{opts: Options{Workers: 2, PerDomain: 1, PoolWorkers: 3, PoolPerDomain: 2}}
	q.run.init(q.opts)
	q.wake = make(chan struct{}, 1)
	// The pool's per-domain limit, then its total.
	first, second, third := q.tryAcquire("a.test", true), q.tryAcquire("a.test", true), q.tryAcquire("a.test", true)
	if !first || !second || third {
		t.Fatal("pool per-domain limit not applied")
	}
	if !q.tryAcquire("b.test", true) || q.tryAcquire("c.test", true) {
		t.Fatal("pool total not applied")
	}
	// A full pool budget takes nothing from the main one, nor its per-domain count.
	if !q.tryAcquire("a.test", false) || !q.tryAcquire("b.test", false) || q.tryAcquire("c.test", false) {
		t.Fatal("main budget wrong while the pool is busy")
	}
	q.release("a.test", true, nil)
	if !q.tryAcquire("c.test", true) {
		t.Fatal("a released pool slot is not reusable")
	}
}

// headerValue returns the unfolded value of the first header field name.
func headerValue(msg, name string) string {
	head, _, _ := strings.Cut(msg, "\r\n\r\n")
	lines := strings.Split(head, "\r\n")
	for i := 0; i < len(lines); i++ {
		k, v, ok := strings.Cut(lines[i], ":")
		if !ok || !strings.EqualFold(k, name) {
			continue
		}
		for i+1 < len(lines) && (strings.HasPrefix(lines[i+1], " ") || strings.HasPrefix(lines[i+1], "\t")) {
			i++
			v += " " + strings.TrimSpace(lines[i])
		}
		return strings.TrimSpace(v)
	}
	return ""
}
