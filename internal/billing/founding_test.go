package billing_test

import (
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/billing"
)

// withFounding adds the founding prices setup-catalog makes and returns
// their ids (monthly, yearly).
func (e *tenv) withFounding() (string, string) {
	m := e.f.addPrice(prodBiz, "month", 1500, billing.FoundingLookupKey("month"))
	y := e.f.addPrice(prodBiz, "year", 15000, billing.FoundingLookupKey("year"))
	return m, y
}

func (e *tenv) foundingCounts() billing.FoundingCounts {
	e.t.Helper()
	n, err := billing.FoundingCountsOf(e.App)
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

type plansFounding struct {
	Founding *struct {
		Plan   string `json:"plan"`
		Limit  int    `json:"limit"`
		Left   int    `json:"left"`
		Prices []struct {
			Interval string `json:"interval"`
			Amount   int64  `json:"amount"`
		} `json:"prices"`
	} `json:"founding"`
}

// TestFoundingPrice: a Business checkout gets the founding price while
// places are left, the place is reserved for the session's lifetime and
// consumed once the subscription is active; monthly <-> yearly keeps the
// founding price, an upgrade to Business Pro ends it for good and the
// place is not given back.
func TestFoundingPrice(t *testing.T) {
	defer billing.SetFoundingLimit(2)()
	e := start(t)
	fm, fy := e.withFounding()

	// The pricing page shows the offer with the places left.
	var plans plansFounding
	if code := e.c.Get("/api/billing/plans", &plans); code != http.StatusOK || plans.Founding == nil ||
		plans.Founding.Limit != 2 || plans.Founding.Left != 2 || len(plans.Founding.Prices) != 2 || plans.Founding.Prices[0].Amount != 1500 {
		t.Fatalf("plans: %d %+v", code, plans.Founding)
	}

	s := e.buy(e.c, "business", "month")
	if got := s.Form.Get("line_items[0][price]"); got != fm {
		t.Fatalf("checkout price %s, want the founding price %s", got, fm)
	}
	exp, _ := strconv.ParseInt(s.Form.Get("expires_at"), 10, 64)
	if d := time.Until(time.Unix(exp, 0)); d < 30*time.Minute || d > 32*time.Minute {
		t.Fatalf("founding session expires in %v", d)
	}
	if n := e.foundingCounts(); n.Reserved != 1 || n.Left != 1 {
		t.Fatalf("after the checkout started: %+v", n)
	}
	_, sub := e.f.complete(s.ID, "paid", "active", prodBiz, "month")
	if code := e.sessionEvent("checkout.session.completed", s); code != http.StatusOK {
		t.Fatalf("completed: %d", code)
	}
	if n := e.foundingCounts(); n.Consumed != 1 || n.Reserved != 0 || n.Left != 1 {
		t.Fatalf("after the subscription is active: %+v", n)
	}
	if e.tier(e.ann).Name != "business" {
		t.Fatalf("tier %s", e.tier(e.ann).Name)
	}

	// Monthly -> yearly keeps the founding price.
	var st fullState
	if code, c := e.do(http.MethodPost, "/api/billing/change", map[string]string{"plan": "business", "interval": "year"}, &st); code != http.StatusOK {
		t.Fatalf("to yearly: %d %s", code, c)
	}
	ups := e.f.callsTo("POST /v1/subscriptions/" + sub)
	if last := ups[len(ups)-1]; last.Form.Get("items[0][price]") != fy {
		t.Fatalf("yearly change used %s, want the founding yearly price %s", last.Form.Get("items[0][price]"), fy)
	}
	if code := e.subEvent("customer.subscription.updated", sub); code != http.StatusOK {
		t.Fatal(code)
	}
	if n := e.foundingCounts(); n.Consumed != 1 {
		t.Fatalf("a founding interval change ended the price: %+v", n)
	}
	// The plan page learns it is a founding subscription (its yearly tail is
	// the founding monthly price, not the normal one).
	if code := e.c.Get("/api/billing", &st); code != http.StatusOK || st.Subscription == nil || !st.Subscription.Founding {
		t.Fatalf("state of a founding subscription: %d %+v", code, st.Subscription)
	}
	// The yearly term continues at the founding monthly price (§ 309 Nr. 9 BGB tail).
	foundTail := false
	for _, c := range e.f.callsTo("POST /v1/subscription_schedules/") {
		if c.Form.Get("phases[1][items][0][price]") == fm {
			foundTail = true
		}
	}
	if !foundTail {
		t.Errorf("the yearly founding term does not continue at the founding monthly price")
	}

	// Upgrading to Business Pro ends the founding price; the place stays used.
	e.f.setSub(sub, func(s *fakeSub) { s.Schedule = "" })
	if code, c := e.do(http.MethodPost, "/api/billing/change", map[string]string{"plan": "business_pro", "interval": "year"}, &st); code != http.StatusOK {
		t.Fatalf("to pro: %d %s", code, c)
	}
	if code := e.subEvent("customer.subscription.updated", sub); code != http.StatusOK {
		t.Fatal(code)
	}
	if n := e.foundingCounts(); n.Ended != 1 || n.Consumed != 0 || n.Left != 1 {
		t.Fatalf("after the upgrade: %+v", n)
	}
	st = fullState{}
	if code := e.c.Get("/api/billing", &st); code != http.StatusOK || st.Subscription == nil || st.Subscription.Founding {
		t.Fatalf("state after the founding price ended: %d %+v", code, st.Subscription)
	}

	// Back to Business (or a new subscription later): the normal price.
	e.f.setSub(sub, func(s *fakeSub) { s.Status = "canceled" })
	if code := e.subEvent("customer.subscription.deleted", sub); code != http.StatusOK {
		t.Fatal(code)
	}
	s2 := e.buy(e.c, "business", "month")
	if got := s2.Form.Get("line_items[0][price]"); got != e.bizMonth || s2.Form.Get("expires_at") != "" {
		t.Fatalf("second checkout of a former founding customer: price %s expires %q", got, s2.Form.Get("expires_at"))
	}
	if n := e.foundingCounts(); n.Ended != 1 || n.Reserved != 0 {
		t.Fatalf("a former founding customer took a place again: %+v", n)
	}
}

// TestFoundingReservationExpiry: a reservation whose session expired is
// released only once Stripe says so; one that completed late keeps its
// place; no place is handed out while Stripe cannot be asked.
func TestFoundingReservationExpiry(t *testing.T) {
	defer billing.SetFoundingLimit(1)()
	e := start(t)
	fm, _ := e.withFounding()
	s := e.buy(e.c, "business", "month")
	if s.Form.Get("line_items[0][price]") != fm {
		t.Fatal("no founding price")
	}
	e.User("bob@uplance.test", pw)
	cb := e.Login("bob@uplance.test", pw)
	// Full: Bob pays the normal price.
	sb := e.buy(cb, "business", "month")
	if sb.Form.Get("line_items[0][price]") != e.bizMonth {
		t.Fatalf("over the limit: price %s", sb.Form.Get("line_items[0][price]"))
	}
	// The clock passes the session's expiry, but Stripe cannot be reached:
	// the place stays reserved.
	billing.Advance(e.App, 2*time.Hour)
	e.f.fail("GET /v1/checkout/sessions/", 500)
	billing.ProcessFoundingReservations(e.App)
	if n := e.foundingCounts(); n.Reserved != 1 || n.Left != 0 {
		t.Fatalf("released without asking Stripe: %+v", n)
	}
	e.f.fail("GET /v1/checkout/sessions/", 0)
	// Stripe says it expired: released.
	e.f.setSession(s.ID, func(fs *fakeSession) { fs.Status = "expired" })
	billing.ProcessFoundingReservations(e.App)
	if n := e.foundingCounts(); n.Reserved != 0 || n.Left != 1 {
		t.Fatalf("after expiry: %+v", n)
	}

	// A new reservation whose checkout completed but whose webhook never
	// came: the worker holds the place for the subscription.
	s3 := e.buy(e.c, "business", "month")
	if s3.Form.Get("line_items[0][price]") != fm {
		t.Fatal("the released place was not offered again")
	}
	e.f.complete(s3.ID, "paid", "active", prodBiz, "month")
	billing.Advance(e.App, 2*time.Hour)
	billing.ProcessFoundingReservations(e.App)
	if n := e.foundingCounts(); n.Consumed != 1 || n.Reserved != 0 || n.Left != 0 {
		t.Fatalf("late completion: %+v", n)
	}

	// checkout.session.expired releases at once.
	e.f.setSession(sb.ID, func(fs *fakeSession) { fs.Status = "expired" })
	if code := e.sessionEvent("checkout.session.expired", sb); code != http.StatusOK {
		t.Fatal(code)
	}
}

// TestFoundingReservationRace: many checkouts at once never take more
// places than there are.
func TestFoundingReservationRace(t *testing.T) {
	defer billing.SetFoundingLimit(5)()
	e := start(t)
	e.withFounding()
	var users []int64
	for i := 0; i < 20; i++ {
		u := e.User(fmt.Sprintf("racer%d@uplance.test", i), pw)
		users = append(users, u.ID)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	got := 0
	for i, uid := range users {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := billing.ReserveFounding(e.App, uid, fmt.Sprintf("tok%d", i))
			if err != nil {
				t.Error(err)
			}
			if ok {
				mu.Lock()
				got++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if n := e.foundingCounts(); got != 5 || n.Reserved != 5 || n.Left != 0 {
		t.Fatalf("%d reservations succeeded, counts %+v", got, n)
	}

	// The same through the whole checkout, concurrently: at most the
	// places left get the founding price.
	defer billing.SetFoundingLimit(8)()
	var prices []string
	for i := 0; i < 6; i++ {
		c := e.Login(fmt.Sprintf("racer%d@uplance.test", 10+i), pw)
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok := e.payLink(c, map[string]string{"purpose": "checkout", "plan": "business", "interval": "month"})
			if code, _, errCode := e.paySession(tok); code != http.StatusOK {
				t.Errorf("pay session: %d %s", code, errCode)
			}
		}()
	}
	wg.Wait()
	e.f.mu.Lock()
	for _, s := range e.f.sessions {
		prices = append(prices, s.Form.Get("line_items[0][price]"))
	}
	e.f.mu.Unlock()
	founding := 0
	for _, p := range prices {
		if p != e.bizMonth {
			founding++
		}
	}
	if n := e.foundingCounts(); founding != 3 || n.Reserved != 8 || n.Left != 0 {
		t.Fatalf("%d founding checkouts of %d, counts %+v", founding, len(prices), n)
	}
}

// TestFoundingSurvivesNewFoundingPrice: re-running setup-catalog with a new
// founding amount (the lookup key moves to a new Price, the old one is
// archived) does not end existing founding subscriptions: they are known by
// their slot, which records their price.
func TestFoundingSurvivesNewFoundingPrice(t *testing.T) {
	e := start(t)
	fm, _ := e.withFounding()
	s := e.buy(e.c, "business", "month")
	if got := s.Form.Get("line_items[0][price]"); got != fm {
		t.Fatalf("checkout price %s, want the founding price %s", got, fm)
	}
	_, sub := e.f.complete(s.ID, "paid", "active", prodBiz, "month")
	if code := e.sessionEvent("checkout.session.completed", s); code != http.StatusOK {
		t.Fatalf("completed: %d", code)
	}
	if n := e.foundingCounts(); n.Consumed != 1 {
		t.Fatalf("after the subscription is active: %+v", n)
	}
	// setup-catalog again with other amounts: new Prices take the lookup
	// keys, the old ones are archived.
	e.f.mu.Lock()
	for _, p := range e.f.prices {
		if lk, _ := p["lookup_key"].(string); lk == billing.FoundingLookupKey("month") || lk == billing.FoundingLookupKey("year") {
			p["lookup_key"], p["active"] = nil, false
		}
	}
	e.f.mu.Unlock()
	e.f.addPrice(prodBiz, "month", 1700, billing.FoundingLookupKey("month"))
	e.f.addPrice(prodBiz, "year", 17000, billing.FoundingLookupKey("year"))
	billing.Advance(e.App, 11*time.Minute) // the catalog is read again
	for range 2 {
		if code := e.subEvent("customer.subscription.updated", sub); code != http.StatusOK {
			t.Fatal(code)
		}
	}
	if n := e.foundingCounts(); n.Consumed != 1 || n.Ended != 0 {
		t.Fatalf("a new founding price ended the founding subscription: %+v", n)
	}
	// A price changed by hand to the normal one still ends it.
	e.f.setSub(sub, func(fs *fakeSub) { fs.Price = e.bizMonth })
	if code := e.subEvent("customer.subscription.updated", sub); code != http.StatusOK {
		t.Fatal(code)
	}
	if n := e.foundingCounts(); n.Consumed != 0 || n.Ended != 1 {
		t.Fatalf("a normal price kept the founding place: %+v", n)
	}
}

// TestFoundingReservationsPerAccount: an account holds at most one founding
// place at a time, and after foundingUnpaidPerDay unpaid reservations in a
// day its checkouts get the normal price, so throwaway accounts cannot keep
// the places from real buyers; other accounts still get the offer.
func TestFoundingReservationsPerAccount(t *testing.T) {
	e := start(t)
	fm, _ := e.withFounding()
	// Reopening checkout (monthly, yearly, a reload) replaces the open
	// session: no limit, the buyer keeps the founding price.
	for i := range 5 {
		interval := "month"
		if i%2 == 1 {
			interval = "year"
		}
		s := e.buy(e.c, "business", interval)
		if got := s.Form.Get("line_items[0][price]"); got == e.bizMonth || got == "" {
			t.Fatalf("checkout %d (replaced before): price %s, want the founding price", i+1, got)
		}
		if n := e.foundingCounts(); n.Reserved != 1 {
			t.Fatalf("checkout %d: %d places reserved by one account", i+1, n.Reserved)
		}
	}
	// Checkouts left open until they ran out count: three in a day.
	for i := range 3 {
		s := e.buy(e.c, "business", "month")
		if got := s.Form.Get("line_items[0][price]"); got != fm {
			t.Fatalf("checkout after %d expired: price %s, want the founding price", i, got)
		}
		e.f.setSession(s.ID, func(fs *fakeSession) { fs.Status = "expired" })
		if code := e.sessionEvent("checkout.session.expired", s); code != http.StatusOK {
			t.Fatal(code)
		}
	}
	s := e.buy(e.c, "business", "month")
	if got := s.Form.Get("line_items[0][price]"); got != e.bizMonth || s.Form.Get("expires_at") != "" {
		t.Fatalf("after three expired reservations: price %s expires %q, want the normal price", got, s.Form.Get("expires_at"))
	}
	e.User("bob@uplance.test", pw)
	cb := e.Login("bob@uplance.test", pw)
	if got := e.buy(cb, "business", "month").Form.Get("line_items[0][price]"); got != fm {
		t.Fatalf("another account: price %s, want the founding price", got)
	}
	// A day later the account may try again.
	billing.Advance(e.App, 25*time.Hour)
	if got := e.buy(e.c, "business", "month").Form.Get("line_items[0][price]"); got != fm {
		t.Fatalf("a day later: price %s, want the founding price", got)
	}
}

// TestFoundingReplacedPerDay: reopening checkout again and again cannot hold
// a place all day.
func TestFoundingReplacedPerDay(t *testing.T) {
	e := start(t)
	fm, _ := e.withFounding()
	for i := range 11 {
		if got := e.buy(e.c, "business", "month").Form.Get("line_items[0][price]"); got != fm {
			t.Fatalf("checkout %d: price %s, want the founding price", i+1, got)
		}
	}
	if got := e.buy(e.c, "business", "month").Form.Get("line_items[0][price]"); got != e.bizMonth {
		t.Fatalf("after ten replaced reservations: price %s, want the normal price", got)
	}
}

// TestFoundingDeclinedPaymentsDoNotCount: a founding subscription whose
// payment was declined (it never became active) frees its place without
// counting as an expired reservation.
func TestFoundingDeclinedPaymentsDoNotCount(t *testing.T) {
	e := start(t)
	fm, _ := e.withFounding()
	for i := range 4 {
		s := e.buy(e.c, "business", "month")
		if got := s.Form.Get("line_items[0][price]"); got != fm {
			t.Fatalf("checkout after %d declined: price %s, want the founding price", i, got)
		}
		_, sub := e.f.complete(s.ID, "unpaid", "incomplete", prodBiz, "month")
		if code := e.sessionEvent("checkout.session.completed", s); code != http.StatusOK {
			t.Fatal(code)
		}
		e.f.setSub(sub, func(fs *fakeSub) { fs.Status = "incomplete_expired" })
		if code := e.subEvent("customer.subscription.updated", sub); code != http.StatusOK {
			t.Fatal(code)
		}
		if n := e.foundingCounts(); n.Reserved != 0 || n.Consumed != 0 {
			t.Fatalf("declined %d: place not freed: %+v", i+1, n)
		}
	}
}

// TestFoundingStateFlag: the billing state says whether this account would
// get the founding price now, by the rule checkout applies.
func TestFoundingStateFlag(t *testing.T) {
	defer billing.SetFoundingLimit(2)()
	e0 := start(t)
	if st := e0.state(e0.c); st.FoundingPrice || st.FoundingLater {
		t.Fatal("no founding prices: the state offers the founding price")
	}
	e := start(t)
	flag := func(c *apptest.Client, want, later bool) {
		t.Helper()
		if st := e.state(c); st.FoundingPrice != want || st.FoundingLater != later {
			t.Fatalf("state: foundingPrice %v foundingLater %v, want %v %v", st.FoundingPrice, st.FoundingLater, want, later)
		}
	}
	fm, _ := e.withFounding()
	flag(e.c, true, false)
	// Three reservations expired unpaid within a day: checkout gives the
	// normal price, and so does the state.
	for range 3 {
		s := e.buy(e.c, "business", "month")
		e.f.setSession(s.ID, func(fs *fakeSession) { fs.Status = "expired" })
		if code := e.sessionEvent("checkout.session.expired", s); code != http.StatusOK {
			t.Fatal(code)
		}
	}
	flag(e.c, false, true)
	if got := e.buy(e.c, "business", "month").Form.Get("line_items[0][price]"); got != e.bizMonth {
		t.Fatalf("blocked account: price %s, want the normal price", got)
	}
	// Both places taken by others: no founding price, and not "later".
	billing.Advance(e.App, 25*time.Hour)
	flag(e.c, true, false)
	for _, m := range []string{"bob@uplance.test", "carol@uplance.test"} {
		e.User(m, pw)
		if got := e.buy(e.Login(m, pw), "business", "month").Form.Get("line_items[0][price]"); got != fm {
			t.Fatalf("%s: price %s, want the founding price", m, got)
		}
	}
	flag(e.c, false, false)
}
