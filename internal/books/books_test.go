package books_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/csv"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"

	_ "uplancemail/internal/admin"
	"uplancemail/internal/apptest"
	"uplancemail/internal/books"
	_ "uplancemail/internal/notify"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// Made-up keys, valid nowhere.
const (
	testKey = "rk_" + "live_fakeBooksReadOnlyKeyForTestsOnly0123456789" // live-shaped: the job runs for live keys only
	pw      = "correct horse battery staple"
)

// outbox keeps the system mail books queues.
type outbox struct {
	mu   sync.Mutex
	sent []sentMail
}

type sentMail struct {
	To          []string
	UserID      int64
	Subject     string
	Body        string
	Attachments map[string][]byte
}

func (o *outbox) Submit(_ context.Context, sub submit.Submission) (submit.Receipt, error) {
	return o.keep(sub)
}

func (o *outbox) SubmitTx(_ context.Context, _ *store.Tx, sub submit.Submission) (submit.Receipt, error) {
	return o.keep(sub)
}

func (o *outbox) keep(sub submit.Submission) (submit.Receipt, error) {
	f, err := sub.Message.Open()
	if err != nil {
		return submit.Receipt{}, err
	}
	defer f.Close()
	m, err := mail.ReadMessage(f)
	if err != nil {
		return submit.Receipt{}, err
	}
	subject, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	sm := sentMail{To: sub.Rcpts, UserID: sub.UserID, Subject: subject, Attachments: map[string][]byte{}}
	_, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil {
		return submit.Receipt{}, err
	}
	mr := multipart.NewReader(m.Body, params["boundary"])
	for {
		p, err := mr.NextPart() // decodes quoted-printable itself
		if err == io.EOF {
			break
		} else if err != nil {
			return submit.Receipt{}, err
		}
		b, _ := io.ReadAll(p)
		if name := p.FileName(); name != "" {
			dec, err := decodeBase64(b)
			if err != nil {
				return submit.Receipt{}, err
			}
			sm.Attachments[name] = dec
		} else {
			sm.Body = strings.ReplaceAll(string(b), "\r\n", "\n")
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sent = append(o.sent, sm)
	return submit.Receipt{ID: int64(len(o.sent))}, nil
}

func (o *outbox) all() []sentMail {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]sentMail{}, o.sent...)
}

type tenv struct {
	*apptest.Env
	t     *testing.T
	f     *fakeStripe
	out   *outbox
	owner *store.User
	c     *apptest.Client
}

// berlin builds a Berlin wall-clock time.
func berlin(y int, m time.Month, d, h, min int) time.Time {
	return time.Date(y, m, d, h, min, 0, 0, books.Berlin)
}

// start runs a server with books on against a fake Stripe, the clock on
// 3 November 2026 in Berlin, and an owner signed in.
func start(t *testing.T, opts ...apptest.Option) *tenv {
	t.Helper()
	f := newFakeStripe(t)
	t.Cleanup(books.SetTestBackend(f.srv.URL))
	e := &tenv{t: t, f: f}
	e.Env = apptest.Start(t, append([]apptest.Option{apptest.WithEnv(books.EnvStripeKey, testKey)}, opts...)...)
	e.out = &outbox{}
	e.App.Outbound.Set(e.out)
	books.SetNow(e.App, berlin(2026, time.November, 3, 12, 0))
	e.Domain("uplance.test")
	e.owner = e.Admin("owner@uplance.test", pw)
	if _, err := e.App.Store.SetStaffRole(context.Background(), e.owner.ID, store.RoleOwner); err != nil {
		t.Fatal(err)
	}
	e.c = e.Login("owner@uplance.test", pw)
	return e
}

func (e *tenv) count(q string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.App.Store.Reader().QueryRow(q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// download GETs a CSV with the client's session.
func (e *tenv) download(c *apptest.Client, path string) (int, []byte) {
	e.t.Helper()
	res, err := c.HTTP.Get(e.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

// october fills the fake with a month of everything the account sees.
func (e *tenv) october() {
	f := e.f
	f.product("uplance_business", "Uplance Mail Business")
	f.product("uplance_support", "Uplance Mail – freiwillige Unterstützung")
	f.product("prod_canna", "Canna sourcecode")

	// A subscription payment: invoice payment → invoice → line → product.
	f.charge("ch_sub", "pi_sub", nil)
	f.invoice("pi_sub", "in_sub", "UPL-0001", "uplance_business")
	f.txn("charge", "ch_sub", berlin(2026, time.October, 5, 10, 0), 1900, 50, nil)
	// Voluntary support: a Checkout Session on the support product.
	f.charge("ch_sup", "pi_sup", map[string]any{"purpose": "support"})
	f.session("pi_sup", "uplance_support", map[string]any{"purpose": "support"})
	f.txn("charge", "ch_sup", berlin(2026, time.October, 6, 10, 0), 1000, 40, nil)
	// Another product of the account (one-off Checkout).
	f.charge("ch_canna", "pi_canna", nil)
	f.session("pi_canna", "prod_canna", nil)
	f.txn("payment", "ch_canna", berlin(2026, time.October, 7, 10, 0), 5000, 100, nil)
	// A charge without anything to find: "unbekannt", still turnover.
	f.charge("ch_x", "", nil)
	f.txn("charge", "ch_x", berlin(2026, time.October, 8, 10, 0), 700, 20, nil)
	// 1 October 00:30 in Berlin is still 30 September in UTC.
	f.charge("ch_early", "", nil)
	f.txn("charge", "ch_early", time.Date(2026, time.September, 30, 22, 30, 0, 0, time.UTC), 300, 10, nil)
	// 31 October 23:30 UTC is 1 November in Berlin: November's.
	f.charge("ch_late", "", nil)
	f.txn("charge", "ch_late", time.Date(2026, time.October, 31, 23, 30, 0, 0, time.UTC), 400, 10, nil)
	// A refund of the other product.
	f.refund("re_1", "ch_canna")
	f.txn("refund", "re_1", berlin(2026, time.October, 10, 10, 0), -2000, 0, nil)
	// A chargeback on the subscription, and won back.
	f.dispute("du_1", "ch_sub")
	f.txn("adjustment", "du_1", berlin(2026, time.October, 12, 10, 0), -1900, 1500, map[string]any{"reporting_category": "dispute"})
	f.txn("adjustment", "du_1", berlin(2026, time.October, 20, 10, 0), 1900, -1500, map[string]any{"reporting_category": "dispute_reversal"})
	// Stripe's own fee, a payout, something else.
	f.txn("stripe_fee", "", berlin(2026, time.October, 15, 10, 0), -120, 0, map[string]any{"description": "Billing - Usage Fee (2026-09-01 - 2026-09-30)"})
	f.txn("payout", "po_1", berlin(2026, time.October, 16, 10, 0), -3000, 0, nil)
	f.txn("reserve_transaction", "", berlin(2026, time.October, 17, 10, 0), -5, 0, nil)
}

type report struct {
	Period   string        `json:"period"`
	Complete bool          `json:"complete"`
	Stored   bool          `json:"stored"`
	Summary  books.Summary `json:"summary"`
	YTD      books.Summary `json:"ytd"`
	Status   books.Status  `json:"status"`
}

func TestMonthReport(t *testing.T) {
	e := start(t)
	e.october()
	var r report
	if code := e.c.Get("/api/admin/books/report?period=2026-10", &r); code != http.StatusOK {
		t.Fatalf("report: %d", code)
	}
	s := r.Summary
	want := books.Summary{Revenue: 1900 + 5000 + 700 + 300, RevenueRefunds: -2000, RevenueDisputes: 0, Support: 1000,
		PaymentFees: 50 + 40 + 100 + 20 + 10 + 1500 - 1500, StripeFees: 120, Payouts: 3000, Other: -5, Count: 11}
	want.NetRevenue = want.Revenue + want.RevenueRefunds
	want.NetSupport = want.Support
	want.Balance = want.NetRevenue + want.NetSupport + want.Other - want.PaymentFees - want.StripeFees
	got := s
	got.Period, got.From, got.To = "", "", ""
	if got != want {
		t.Fatalf("summary\n got %+v\nwant %+v", got, want)
	}
	if s.From != "2026-10-01" || s.To != "2026-10-31" || !r.Complete {
		t.Fatalf("period: %+v complete=%v", s, r.Complete)
	}
	// Support never counts as turnover.
	if r.Status.YTD != want.NetRevenue || r.Status.Year != 2026 || len(r.Status.Checks) != 3 || r.Status.Checks[2].State != books.StateBelow {
		t.Fatalf("status: %+v", r.Status)
	}

	// November (running) holds the late charge.
	var nov report
	if code := e.c.Get("/api/admin/books/report?period=2026-11", &nov); code != http.StatusOK || nov.Summary.Revenue != 400 || nov.Complete {
		t.Fatalf("november: %d %+v", code, nov)
	}
	if code := e.c.Get("/api/admin/books/report?period=2026-12", nil); code != http.StatusBadRequest {
		t.Fatalf("future month: %d", code)
	}

	// The journal.
	code, body := e.download(e.c, "/api/admin/books/journal.csv?period=2026-10")
	if code != http.StatusOK {
		t.Fatalf("journal: %d %s", code, body)
	}
	if !bytes.HasPrefix(body, []byte("\xef\xbb\xbf")) {
		t.Fatal("journal: no BOM")
	}
	cr := csv.NewReader(bytes.NewReader(body[3:]))
	cr.Comma = ';'
	rows, err := cr.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rows[0], ";") != "Datum;Beleg (Stripe-ID);Art;Produkt;Kategorie;Brutto;Gebühr;Netto;Währung;Rechnungsnummer;Verfügbar ab" {
		t.Fatalf("header: %v", rows[0])
	}
	if len(rows) != 12 {
		t.Fatalf("rows: %d\n%s", len(rows), body)
	}
	byBeleg := map[string][]string{}
	for _, r := range rows[1:] {
		byBeleg[r[1]+"|"+r[5]] = r
	}
	check := func(key string, want ...string) {
		t.Helper()
		r := byBeleg[key]
		if r == nil {
			t.Fatalf("no row %s in\n%s", key, body)
		}
		for i, w := range want {
			if w != "*" && r[i] != w {
				t.Fatalf("row %s col %d: %q, want %q (%v)", key, i, r[i], w, r)
			}
		}
	}
	check("ch_early|3,00", "01.10.2026", "ch_early", books.KindIncome, "unbekannt", books.CatRevenue, "3,00", "0,10", "2,90", "EUR", "", "03.10.2026")
	check("ch_sub|19,00", "05.10.2026", "ch_sub", books.KindIncome, "Uplance Mail Business", books.CatRevenue, "19,00", "0,50", "18,50", "EUR", "UPL-0001")
	check("ch_sup|10,00", "*", "*", books.KindIncome, "Uplance Mail – freiwillige Unterstützung", books.CatSupport)
	check("ch_canna|50,00", "*", "*", books.KindIncome, "Canna sourcecode", books.CatRevenue, "50,00", "1,00", "49,00")
	check("re_1|-20,00", "10.10.2026", "re_1", books.KindRefund, "Canna sourcecode", books.CatRevenue, "-20,00", "0,00", "-20,00")
	check("du_1|-19,00", "*", "du_1", books.KindDispute, "Uplance Mail Business", books.CatRevenue, "-19,00", "15,00", "-34,00", "EUR", "UPL-0001")
	check("du_1|19,00", "*", "du_1", books.KindDisputeReversal, "*", "*", "19,00", "-15,00", "34,00")
	check("po_1|-30,00", "*", "po_1", books.KindPayout, "", books.CatTransit)
	for _, r := range rows[1:] {
		switch {
		case r[2] == books.KindStripeFee:
			if r[4] != books.CatExpense || r[5] != "-1,20" || !strings.HasPrefix(r[3], "Billing") {
				t.Fatalf("stripe fee: %v", r)
			}
		case strings.HasPrefix(r[2], books.KindOther):
			if r[2] != "Sonstiges (reserve_transaction)" {
				t.Fatalf("other: %v", r)
			}
		}
	}
	// Nothing personal: no customer name, e-mail, address, description.
	for _, bad := range []string{"Mustermann", "example.test", "Geheimweg", "Private", "Order for"} {
		if bytes.Contains(body, []byte(bad)) {
			t.Fatalf("journal holds %q", bad)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_log WHERE action = 'books.export' AND target = '2026-10'`); n != 1 {
		t.Fatalf("export audits: %d", n)
	}
	code, sum := e.download(e.c, "/api/admin/books/summary.csv?period=2026")
	if code != http.StatusOK || !bytes.HasPrefix(sum, []byte("\xef\xbb\xbf")) || !bytes.Contains(sum, []byte("Umsatzerlöse netto (Umsatz nach § 19 UStG);")) ||
		!bytes.Contains(sum, []byte("Reverse Charge, § 13b UStG")) {
		t.Fatalf("summary csv: %d\n%s", code, sum)
	}
	if n := e.count(`SELECT count(*) FROM audit_log WHERE action = 'books.export'`); n != 2 {
		t.Fatalf("export audits: %d", n)
	}
	// The year: October and the running November.
	code, year := e.download(e.c, "/api/admin/books/journal.csv?period=2026")
	if code != http.StatusOK || bytes.Count(year, []byte("\r\n")) != 1+11+1 || bytes.Count(year, []byte("\xef\xbb\xbf")) != 1 {
		t.Fatalf("year journal: %d\n%s", code, year)
	}
}

func TestMonthlyRun(t *testing.T) {
	e := start(t)
	e.october()
	if err := books.RunDue(e.App); err != nil {
		t.Fatal(err)
	}
	mails := e.out.all()
	if len(mails) != 1 {
		t.Fatalf("mails: %d", len(mails))
	}
	m := mails[0]
	if m.Subject != "Buchhaltung Oktober 2026" || m.UserID != e.owner.ID || len(m.To) != 1 || m.To[0] != "owner@uplance.test" {
		t.Fatalf("mail: %+v", m)
	}
	if !strings.Contains(m.Body, "Umsatzerlöse netto (Umsatz nach § 19 UStG): 59,00 € (59,00 €)") || !strings.Contains(m.Body, "Zuflussprinzip") ||
		!strings.Contains(m.Body, "Reverse Charge") || strings.Contains(m.Body, "Mustermann") {
		t.Fatalf("body:\n%s", m.Body)
	}
	j := m.Attachments["buchungsjournal-2026-10.csv"]
	if !bytes.HasPrefix(j, []byte("\xef\xbb\xbf")) || bytes.Count(j, []byte("\r\n")) != 12 {
		t.Fatalf("journal attachment:\n%s", j)
	}
	if s := m.Attachments["zusammenfassung-2026-01-bis-10.csv"]; !bytes.Contains(s, []byte("Kleinunternehmerregelung")) {
		t.Fatalf("summary attachment:\n%s", s)
	}
	if e.count(`SELECT count(*) FROM books_runs WHERE month = '2026-10'`) != 1 || e.count(`SELECT count(*) FROM books_reports WHERE month = '2026-10'`) != 1 {
		t.Fatal("run not recorded")
	}
	// Once only: neither the worker nor a second run sends again.
	if err := books.RunDue(e.App); err != nil {
		t.Fatal(err)
	}
	if made, err := books.RunMonth(e.App, 2026, 10); err != nil || made {
		t.Fatalf("second run: %v %v", made, err)
	}
	if len(e.out.all()) != 1 {
		t.Fatalf("mails: %d", len(e.out.all()))
	}
	// The stored month is read back without Stripe.
	before := e.f.callCount("GET /v1/balance_transactions")
	var r report
	if code := e.c.Get("/api/admin/books/report?period=2026-10", &r); code != http.StatusOK || !r.Stored || r.Summary.NetRevenue != 5900 {
		t.Fatalf("stored report: %d %+v", code, r)
	}
	// The months around it (the year before, January to September) are cached.
	if n := e.f.callCount("GET /v1/balance_transactions") - before; n != 0 {
		t.Fatalf("balance transaction calls: %d (cached months must not be read again)", n)
	}
	var st books.StateDTO
	if code := e.c.Get("/api/admin/books", &st); code != http.StatusOK || !st.Configured || len(st.Months) != 1 || st.LastRun != "2026-10" {
		t.Fatalf("state: %d %+v", code, st)
	}
	// Only read calls with the books key.
	if len(e.f.keys) != 1 || !e.f.keys[testKey] {
		t.Fatalf("keys: %v", e.f.keys)
	}
}

func TestBerlinBoundaries(t *testing.T) {
	e := start(t)
	// Summer time: 31 August 22:30 UTC is 1 September 00:30 in Berlin.
	e.f.charge("ch_a", "", nil)
	e.f.txn("charge", "ch_a", time.Date(2026, time.August, 31, 22, 30, 0, 0, time.UTC), 100, 0, nil)
	// Winter time: 31 December 23:30 UTC is 1 January in Berlin.
	e.f.charge("ch_b", "", nil)
	e.f.txn("charge", "ch_b", time.Date(2025, time.December, 31, 23, 30, 0, 0, time.UTC), 200, 0, nil)
	var r report
	for _, c := range []struct {
		period string
		want   int64
	}{{"2026-08", 0}, {"2026-09", 100}, {"2025-12", 0}, {"2026-01", 200}, {"2025", 0}} {
		if code := e.c.Get("/api/admin/books/report?period="+c.period, &r); code != http.StatusOK || r.Summary.Revenue != c.want {
			t.Fatalf("%s: %d revenue %d, want %d", c.period, code, r.Summary.Revenue, c.want)
		}
	}
}

// mails lists the mails whose subject is subject.
func (e *tenv) mails(subject string) []sentMail {
	var out []sentMail
	for _, m := range e.out.all() {
		if m.Subject == subject {
			out = append(out, m)
		}
	}
	return out
}

// big adds a one-off payment of a product.
func (e *tenv) big(id string, at time.Time, cents int64) {
	e.f.charge(id, "pi_"+id, nil)
	e.f.session("pi_"+id, "prod_big", nil)
	e.f.txn("charge", id, at, cents, 0, nil)
}

func TestThresholdNotesToOwnerOnly(t *testing.T) {
	e := start(t)
	e.f.product("prod_big", "Großauftrag")
	// The year before: over 25,000 €.
	e.big("ch_prev", berlin(2025, time.June, 1, 12, 0), 30_000_00)
	// September: 85,000 € (80 % of 100,000 € and over 25,000 €);
	// a support payment of 20,000 € does not count.
	e.big("ch_sep", berlin(2026, time.September, 10, 12, 0), 85_000_00)
	e.f.product("uplance_support", "Unterstützung")
	e.f.charge("ch_gift", "pi_gift", map[string]any{"purpose": "support"})
	e.f.txn("charge", "ch_gift", berlin(2026, time.September, 11, 12, 0), 20_000_00, 0, nil)

	books.SetNow(e.App, berlin(2026, time.October, 1, 3, 0))
	if made, err := books.RunMonth(e.App, 2026, 9); err != nil || !made {
		t.Fatalf("september: %v %v", made, err)
	}
	notes := e.mails(books.ThresholdSubject)
	if len(notes) != 1 || notes[0].UserID != e.owner.ID || notes[0].To[0] != "owner@uplance.test" ||
		!strings.Contains(notes[0].Body, "80 % der 100.000-€-Grenze") || !strings.Contains(notes[0].Body, "25.000-€-Grenze") ||
		!strings.Contains(notes[0].Body, "85.000,00 €") {
		t.Fatalf("threshold notes: %+v", notes)
	}
	if len(e.mails("Buchhaltung September 2026")) != 1 {
		t.Fatal("no monthly mail")
	}
	if e.count(`SELECT count(*) FROM books_alerts WHERE year = 2026 AND mode = 'live' AND threshold IN ('100k_80', '25k_100')`) != 2 {
		t.Fatal("thresholds not remembered")
	}
	// Nothing for the other admins: no admin alert of any kind about it.
	time.Sleep(100 * time.Millisecond)
	if n := e.count(`SELECT count(*) FROM notify_alerts WHERE kind LIKE 'books%' OR title LIKE '%Kleinunternehmer%' OR body LIKE '%Kleinunternehmer%'`); n != 0 {
		t.Fatalf("admin alerts: %d", n)
	}
	var r report
	if code := e.c.Get("/api/admin/books/report?period=2026-09", &r); code != http.StatusOK {
		t.Fatalf("report: %d", code)
	}
	states := map[string]string{}
	for _, c := range r.Status.Checks {
		states[c.Name] = c.State
	}
	if r.Status.YTD != 85_000_00 || r.Status.PrevYear != 30_000_00 || states["prev25k"] != books.StateExceeded ||
		states["cur25k"] != books.StateExceeded || states["cur100k"] != books.StateApproaching {
		t.Fatalf("status: %+v", r.Status)
	}

	// The running month is checked daily: 20,000 € on 10 October passes
	// 100,000 €, told on that day, not at month end.
	e.big("ch_oct", berlin(2026, time.October, 10, 12, 0), 20_000_00)
	books.SetNow(e.App, berlin(2026, time.October, 10, 18, 0))
	if err := books.CheckDaily(e.App); err != nil {
		t.Fatal(err)
	}
	notes = e.mails(books.ThresholdSubject)
	if len(notes) != 2 || !strings.Contains(notes[1].Body, "100.000-€-Grenze überschritten") || strings.Contains(notes[1].Body, "80 % der") {
		t.Fatalf("daily note: %+v", notes)
	}
	// Once: neither the same day, the next day nor October's report repeats it.
	if err := books.CheckDaily(e.App); err != nil {
		t.Fatal(err)
	}
	books.SetNow(e.App, berlin(2026, time.October, 11, 9, 0))
	if err := books.CheckDaily(e.App); err != nil {
		t.Fatal(err)
	}
	books.SetNow(e.App, berlin(2026, time.November, 1, 3, 0))
	if err := books.RunDue(e.App); err != nil {
		t.Fatal(err)
	}
	if n := len(e.mails(books.ThresholdSubject)); n != 2 {
		t.Fatalf("threshold notes: %d", n)
	}
	if len(e.mails("Buchhaltung Oktober 2026")) != 1 || e.count(`SELECT count(*) FROM books_alerts`) != 3 {
		t.Fatal("october")
	}
}

func TestStripeDownRetriesNextDay(t *testing.T) {
	e := start(t)
	e.october()
	e.f.fail("/v1/products", http.StatusInternalServerError)
	if err := books.RunDue(e.App); err == nil {
		t.Fatal("run with Stripe down succeeded")
	}
	if len(e.out.all()) != 0 || e.count(`SELECT count(*) FROM books_runs`) != 0 || e.count(`SELECT count(*) FROM books_reports`) != 0 {
		t.Fatal("half a report")
	}
	// The same day: not tried again.
	before := e.f.callCount("GET ")
	if err := books.RunDue(e.App); err != nil {
		t.Fatal(err)
	}
	if e.f.callCount("GET ") != before || len(e.out.all()) != 0 {
		t.Fatal("retried the same day")
	}
	// Failing on the next two days too: on the third the owner is told,
	// without a figure; once.
	for day := 4; day <= 6; day++ {
		books.SetNow(e.App, berlin(2026, time.November, day, 1, 0))
		if err := books.RunDue(e.App); err == nil {
			t.Fatal("run with Stripe down succeeded")
		}
		if want := map[bool]int{true: 1, false: 0}[day >= 5]; len(e.mails(books.FailureSubject)) != want {
			t.Fatalf("day %d: failure mails %d, want %d", day, len(e.mails(books.FailureSubject)), want)
		}
	}
	f := e.mails(books.FailureSubject)[0]
	if f.UserID != e.owner.ID || !strings.Contains(f.Body, "2026-10") || strings.Contains(f.Body, "€") || len(f.Attachments) != 0 {
		t.Fatalf("failure mail: %+v", f)
	}
	// The next day it works.
	e.f.fail("/v1/products", 0)
	books.SetNow(e.App, berlin(2026, time.November, 7, 1, 0))
	if err := books.RunDue(e.App); err != nil {
		t.Fatal(err)
	}
	if len(e.mails("Buchhaltung Oktober 2026")) != 1 || len(e.mails(books.FailureSubject)) != 1 {
		t.Fatalf("mails: %+v", e.out.all())
	}
}

func TestCatchUpMissedMonths(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	// The last run was July 2026; August to October are missing.
	if err := e.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO books_runs (month, created_at, summary, mode) VALUES ('2026-07', ?, '{}', 'live')`, time.Now().UnixMilli())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := books.RunDue(e.App); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range e.out.all() {
		got = append(got, m.Subject)
	}
	if strings.Join(got, "|") != "Buchhaltung August 2026|Buchhaltung September 2026|Buchhaltung Oktober 2026" {
		t.Fatalf("mails: %v", got)
	}
	// A gap of more than a year: only the last twelve months.
	if err := e.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM books_runs`)
		if err == nil {
			_, err = tx.ExecContext(ctx, `INSERT INTO books_runs (month, created_at, summary, mode) VALUES ('2024-01', ?, '{}', 'live')`, time.Now().UnixMilli())
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	books.SetNow(e.App, berlin(2026, time.November, 4, 1, 0))
	if err := books.RunDue(e.App); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM books_runs WHERE month BETWEEN '2025-11' AND '2026-10'`); n != 12 {
		t.Fatalf("caught up: %d", n)
	}
	if e.count(`SELECT count(*) FROM books_runs WHERE month BETWEEN '2024-02' AND '2025-10'`) != 0 {
		t.Fatal("more than twelve months caught up")
	}
}

func TestTestKeyNeverStoresOrSends(t *testing.T) {
	e := start(t, apptest.WithEnv(books.EnvStripeKey, "rk_test_fakeBooksSandboxKey0123456789"))
	e.october()
	ctx := context.Background()
	// A stored live report of October (made with the live key earlier).
	if err := e.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO books_reports (month, journal, summary, created_at, mode) VALUES ('2026-10', x'00', '{"netRevenue": 1}', ?, 'live')`,
			time.Now().UnixMilli())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := books.RunDue(e.App); err != nil {
		t.Fatal(err)
	}
	if err := books.CheckDaily(e.App); err != nil {
		t.Fatal(err)
	}
	if _, err := books.RunMonth(e.App, 2026, 10); err == nil {
		t.Fatal("a test key made a report")
	}
	if len(e.out.all()) != 0 || e.count(`SELECT count(*) FROM books_runs`) != 0 || e.count(`SELECT count(*) FROM books_alerts`) != 0 {
		t.Fatal("a test key stored or sent something")
	}
	// The page is computed live from the test account, the live row ignored.
	var r report
	if code := e.c.Get("/api/admin/books/report?period=2026-10", &r); code != http.StatusOK || r.Stored || r.Summary.NetRevenue != 5900 {
		t.Fatalf("report: %d %+v", code, r)
	}
	var st books.StateDTO
	if code := e.c.Get("/api/admin/books", &st); code != http.StatusOK || st.Mode != "test" || st.ReportsStored || st.OtherModeRows != 1 ||
		len(st.Months) != 0 {
		t.Fatalf("state: %d %+v", code, st)
	}
}

func TestKeys(t *testing.T) {
	stateWith := func(t *testing.T, opts ...apptest.Option) books.StateDTO {
		e := start(t, opts...)
		var st books.StateDTO
		if code := e.c.Get("/api/admin/books", &st); code != http.StatusOK {
			t.Fatalf("state: %d", code)
		}
		return st
	}
	has := func(list []string, s string) bool {
		for _, p := range list {
			if strings.Contains(p, s) {
				return true
			}
		}
		return false
	}
	if st := stateWith(t, apptest.WithEnv(books.EnvStripeKey, "sk_" + "live_fakeFullAccessSecretKey0123456789")); st.Configured || !has(st.Problems, "sk_live_") {
		t.Fatalf("sk_live_: %+v", st)
	}
	if st := stateWith(t, apptest.WithEnv(books.EnvStripeKey, "sk_test_fakeFullAccessSecretKey0123456789")); !st.Configured || st.Mode != "test" ||
		!has(st.Problems, "sk_test_") {
		t.Fatalf("sk_test_: %+v", st)
	}
	// Billing's restricted key is never reused.
	if st := stateWith(t, apptest.WithEnv("UPLANCEMAIL_STRIPE_API_KEY", testKey)); st.Configured || !has(st.Problems, "billing's key") {
		t.Fatalf("billing's key: %+v", st)
	}
}

func TestSupportProductAsBilling(t *testing.T) {
	// Not a product id: billing turns support off, so nothing is support here.
	e := start(t, apptest.WithEnv("UPLANCEMAIL_BILLING_SUPPORT_PRODUCT", "not a product!"))
	e.october()
	var r report
	if code := e.c.Get("/api/admin/books/report?period=2026-10", &r); code != http.StatusOK || r.Summary.Support != 0 || r.Summary.Revenue != 7900+1000 {
		t.Fatalf("report: %d %+v", code, r.Summary)
	}
	var st books.StateDTO
	if e.c.Get("/api/admin/books", &st); !st.Configured || st.SupportProduct != "" || len(st.Problems) != 1 ||
		!strings.Contains(st.Problems[0], "UPLANCEMAIL_BILLING_SUPPORT_PRODUCT") {
		t.Fatalf("state: %+v", st)
	}
	// Another valid id is used as billing uses it.
	e2 := start(t, apptest.WithEnv("UPLANCEMAIL_BILLING_SUPPORT_PRODUCT", "prod_canna"))
	e2.october()
	if code := e2.c.Get("/api/admin/books/report?period=2026-10", &r); code != http.StatusOK || r.Summary.Support != 1000+5000 ||
		r.Summary.SupportRefunds != -2000 {
		t.Fatalf("other support product: %d %+v", code, r.Summary)
	}
}

func TestRefundReversedAndStripeFees(t *testing.T) {
	e := start(t)
	e.f.charge("ch_r", "", nil)
	e.f.txn("charge", "ch_r", berlin(2026, time.October, 2, 10, 0), 10000, 0, nil)
	e.f.refund("re_r", "ch_r")
	e.f.txn("refund", "re_r", berlin(2026, time.October, 3, 10, 0), -10000, 0, nil)
	e.f.txn("refund_failure", "re_r", berlin(2026, time.October, 4, 10, 0), 10000, 0, nil)
	// A support refund reversed stays support.
	e.f.product("uplance_support", "Unterstützung")
	e.f.charge("ch_s", "pi_s", map[string]any{"purpose": "support"})
	e.f.txn("charge", "ch_s", berlin(2026, time.October, 5, 10, 0), 500, 0, nil)
	e.f.refund("re_s", "ch_s")
	e.f.txn("refund", "re_s", berlin(2026, time.October, 6, 10, 0), -500, 0, nil)
	e.f.txn("payment_failure_refund", "re_s", berlin(2026, time.October, 7, 10, 0), 500, 0, nil)
	e.f.txn("payment_reversal", "ch_r", berlin(2026, time.October, 8, 10, 0), 300, 0, nil)
	e.f.txn("stripe_fx_fee", "", berlin(2026, time.October, 9, 10, 0), -30, 0, map[string]any{"description": "FX fee"})
	e.f.txn("tax_fee", "", berlin(2026, time.October, 10, 10, 0), -20, 0, map[string]any{"description": "Stripe Tax"})
	var r report
	if code := e.c.Get("/api/admin/books/report?period=2026-10", &r); code != http.StatusOK {
		t.Fatal(code)
	}
	s := r.Summary
	if s.NetRevenue != 10000+300 || s.RevenueRefunds != -10000+10000+300 || s.NetSupport != 500 || s.Other != 0 || s.StripeFees != 50 {
		t.Fatalf("summary: %+v", s)
	}
	_, body := e.download(e.c, "/api/admin/books/journal.csv?period=2026-10")
	if bytes.Count(body, []byte(";"+books.KindRefundReversed+";")) != 3 || bytes.Count(body, []byte(";"+books.KindStripeFee+";")) != 2 {
		t.Fatalf("journal:\n%s", body)
	}
}

func TestCSVFormulaGuard(t *testing.T) {
	e := start(t)
	names := []string{"=HYPERLINK(\"http://x\",\"a\")", " =1+1", "＝1+1", " =1+1", "\u200b=1+1", "|calc", "%0A=1+1", "\n=1+1", "-2+3",
		"+1", "@SUM(1)"}
	for i, n := range names {
		id := "p" + string(rune('a'+i))
		e.f.product(id, n)
		e.f.charge("ch_"+id, "pi_"+id, nil)
		e.f.session("pi_"+id, id, nil)
		e.f.txn("charge", "ch_"+id, berlin(2026, time.October, 1+i, 10, 0), 100, 0, nil)
	}
	e.f.txn("stripe_fee", "", berlin(2026, time.October, 20, 10, 0), -1, 0, map[string]any{"description": "@SUM(1)", "currency": "=eur"})
	_, body := e.download(e.c, "/api/admin/books/journal.csv?period=2026-10")
	cr := csv.NewReader(bytes.NewReader(body[3:]))
	cr.Comma = ';'
	rows, err := cr.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows[1:] {
		for _, c := range []int{1, 3, 8} {
			if r[c] != "" && !strings.HasPrefix(r[c], "'") && strings.ContainsAny(string([]rune(r[c])[:1]), "=+-@|% \n ") {
				t.Errorf("column %d not guarded: %q", c, r[c])
			}
		}
		if strings.Contains(r[3], "1+1") && !strings.HasPrefix(r[3], "'") {
			t.Errorf("not guarded: %q", r[3])
		}
	}
}

func TestStripeCallBudget(t *testing.T) {
	e := start(t)
	e.f.product("prod", "P")
	for i := 0; i < 20; i++ {
		id := "ch_n" + string(rune('a'+i))
		e.f.charge(id, "pi_"+id, nil)
		e.f.session("pi_"+id, "prod", nil)
		e.f.txn("charge", id, berlin(2026, time.November, 2, 10, i), 100, 0, nil)
	}
	view := func() int {
		before := e.f.callCount("GET ")
		var r report
		if code := e.c.Get("/api/admin/books/report?period=2026", &r); code != http.StatusOK || r.Summary.Revenue != 2000 {
			t.Fatalf("year view: %d %+v", code, r.Summary)
		}
		return e.f.callCount("GET ") - before
	}
	first := view()
	if first == 0 || first > 23+7+20*5 {
		t.Fatalf("first view: %d calls", first)
	}
	// Within five minutes: nothing is read again.
	if n := view(); n != 0 {
		t.Fatalf("second view: %d calls", n)
	}
	// After the running month expires only its transactions are listed again
	// (20 per 3-item page: 7 calls); the products stay resolved.
	books.SetNow(e.App, berlin(2026, time.November, 3, 12, 6))
	if n := view(); n != 7 {
		t.Fatalf("view after the TTL: %d calls", n)
	}
	if books.Resolved(e.App) != 20 {
		t.Fatalf("resolved: %d", books.Resolved(e.App))
	}
}

func TestOwnerOnly(t *testing.T) {
	e := start(t)
	paths := []string{"/api/admin/books", "/api/admin/books/report?period=2026-10", "/api/admin/books/journal.csv?period=2026-10",
		"/api/admin/books/summary.csv?period=2026-10"}
	e.Admin("admin@uplance.test", pw)
	others := map[string]*apptest.Client{"admin": e.Login("admin@uplance.test", pw)}
	for _, role := range []string{store.RoleModerator, store.RoleSupport} {
		u := e.User(role+"@uplance.test", pw)
		if _, err := e.App.Store.SetStaffRole(context.Background(), u.ID, role); err != nil {
			t.Fatal(err)
		}
		others[role] = e.Login(role+"@uplance.test", pw)
	}
	e.User("ann@uplance.test", pw)
	others["user"] = e.Login("ann@uplance.test", pw)
	for who, c := range others {
		for _, p := range paths {
			if code, _ := e.download(c, p); code != http.StatusForbidden {
				t.Errorf("%s %s: %d", who, p, code)
			}
		}
	}
	if code, _ := e.download(e.Client(), "/api/admin/books"); code != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d", code)
	}
	// The owner too, when another site starts the request.
	for _, site := range []string{"cross-site", "same-site"} {
		for _, p := range paths {
			req, _ := http.NewRequest(http.MethodGet, e.URL+p, nil)
			req.Header.Set("Sec-Fetch-Site", site)
			res, err := e.c.HTTP.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("owner, %s %s: %d", site, p, res.StatusCode)
			}
		}
	}
	for _, site := range []string{"same-origin", "none"} {
		req, _ := http.NewRequest(http.MethodGet, e.URL+"/api/admin/books", nil)
		req.Header.Set("Sec-Fetch-Site", site)
		res, err := e.c.HTTP.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Errorf("owner, %s: %d", site, res.StatusCode)
		}
	}
	if e.count(`SELECT count(*) FROM audit_log WHERE action = 'books.export'`) != 0 || e.f.callCount("GET ") != 0 {
		t.Fatal("a refused request exported or read Stripe")
	}
}

func TestOffWithoutKey(t *testing.T) {
	f := newFakeStripe(t)
	t.Cleanup(books.SetTestBackend(f.srv.URL))
	env := apptest.Start(t)
	env.Domain("uplance.test")
	owner := env.Admin("owner@uplance.test", pw)
	if _, err := env.App.Store.SetStaffRole(context.Background(), owner.ID, store.RoleOwner); err != nil {
		t.Fatal(err)
	}
	c := env.Login("owner@uplance.test", pw)
	var st books.StateDTO
	if code := c.Get("/api/admin/books", &st); code != http.StatusOK || st.Configured || st.Env != books.EnvStripeKey {
		t.Fatalf("state: %d %+v", code, st)
	}
	var apiErr apptest.APIError
	if code := c.Do(http.MethodGet, "/api/admin/books/report?period=2026-10", nil, nil, &apiErr); code != http.StatusNotFound ||
		apiErr.Error.Code != "books_not_configured" {
		t.Fatalf("report: %d %+v", code, apiErr)
	}
	if err := books.RunDue(env.App); err != nil {
		t.Fatal(err)
	}
	if _, err := books.RunMonth(env.App, 2026, 10); err == nil {
		t.Fatal("run without a key")
	}
	// The retention still applies without a key.
	ctx := context.Background()
	if err := env.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO books_reports (month, journal, summary, created_at) VALUES ('2010-01', x'00', '{}', 0)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := books.Prune(env.App); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = env.App.Store.Reader().QueryRow(`SELECT count(*) FROM books_reports`).Scan(&n)
	if n != 0 || len(f.calls) != 0 {
		t.Fatalf("kept %d, Stripe calls %v", n, f.calls)
	}
}

func TestPrune(t *testing.T) {
	e := start(t) // 3 November 2026
	ctx := context.Background()
	made := func(y int, m time.Month, d int) int64 { return berlin(y, m, d, 12, 0).UnixMilli() }
	// Made in 2014: kept until the end of 2014 + 10 + 1 = 2025. Made in 2015
	// (December 2014's report, sent in January): kept through 2026.
	rows := []struct {
		month string
		at    int64
	}{{"2014-11", made(2014, time.December, 1)}, {"2014-12", made(2015, time.January, 1)}, {"2026-10", made(2026, time.November, 1)}}
	if err := e.App.Store.Write(ctx, func(tx *store.Tx) error {
		for _, r := range rows {
			if _, err := tx.ExecContext(ctx, `INSERT INTO books_reports (month, journal, summary, created_at) VALUES (?, x'00', '{}', ?)`, r.month, r.at); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO books_runs (month, summary, created_at) VALUES (?, '{}', ?)`, r.month, r.at); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO books_alerts (year, threshold, created_at) VALUES (2014, '25k_100', ?)`, made(2014, time.June, 1))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := books.Prune(e.App); err != nil {
		t.Fatal(err)
	}
	if e.count(`SELECT count(*) FROM books_reports WHERE month = '2014-11'`) != 0 || e.count(`SELECT count(*) FROM books_reports`) != 2 ||
		e.count(`SELECT count(*) FROM books_runs`) != 2 || e.count(`SELECT count(*) FROM books_alerts`) != 0 {
		t.Fatal("prune")
	}
	// In 2027 the one made in 2015 goes too.
	books.SetNow(e.App, berlin(2027, time.January, 2, 12, 0))
	if err := books.Prune(e.App); err != nil {
		t.Fatal(err)
	}
	if e.count(`SELECT count(*) FROM books_reports`) != 1 {
		t.Fatal("prune 2027")
	}
}

func decodeBase64(b []byte) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(b)), ""))
}
