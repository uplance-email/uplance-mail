package billing_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/billing"
	"uplancemail/internal/store"
)

// invite records that referred signed up with referrer's link (as
// referral.Attach does), in status.
func (e *tenv) invite(referrer, referred int64, status string) {
	e.t.Helper()
	if err := e.App.Store.Write(context.Background(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(context.Background(), `INSERT INTO referral_referrals (referred_id, referrer_id, status, created_at)
			VALUES (?, ?, ?, ?)`, referred, referrer, status, time.Now().UnixMilli())
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
}

// subscribe buys plan for c (monthly) and completes it: active.
func (e *tenv) subscribe(c *apptest.Client, plan, product string) (customer, sub string) {
	e.t.Helper()
	s := e.buy(c, plan, "month")
	customer, sub = e.f.complete(s.ID, "paid", "active", product, "month")
	if code := e.sessionEvent("checkout.session.completed", s); code != http.StatusOK {
		e.t.Fatalf("checkout.session.completed: HTTP %d", code)
	}
	return customer, sub
}

// setReferral changes the status of referred's referral (as the program's
// worker or an administrator would).
func (e *tenv) setReferral(referred int64, status string) {
	e.t.Helper()
	if err := e.App.Store.Write(context.Background(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(context.Background(), `UPDATE referral_referrals SET status = ?, decided_at = ? WHERE referred_id = ?`,
			status, time.Now().UnixMilli(), referred)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *tenv) reconcile() {
	e.t.Helper()
	if err := billing.ReconcileReferrals(e.App); err != nil {
		e.t.Fatal(err)
	}
}

func (e *tenv) invoicePaid(id, customer string) {
	e.t.Helper()
	if code := e.event("", "invoice.paid", map[string]any{"id": id, "object": "invoice", "customer": customer}); code != http.StatusOK {
		e.t.Fatalf("invoice.paid: HTTP %d", code)
	}
}

func (e *tenv) balances(customer string) []int64 {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()
	var out []int64
	for _, b := range e.f.balance {
		if b.Customer == customer {
			out = append(out, b.Amount)
		}
	}
	return out
}

func (e *tenv) effTier(uid int64) string {
	e.t.Helper()
	tr, err := e.App.Store.EffectiveTier(context.Background(), uid)
	if err != nil {
		e.t.Fatal(err)
	}
	return tr.Name
}

// TestPaidReferral: the invited account's first paid invoice gives the free
// inviter a month of Business (a grant) and the paying invited account a
// credit of one Business month; once per referral, idempotent per event;
// a refund takes both back, once.
func TestPaidReferral(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	bob := e.User("bob@uplance.test", pw)
	cb := e.Login("bob@uplance.test", pw)
	e.invite(e.ann.ID, bob.ID, "pending")
	cust, sub := e.subscribe(cb, "business", prodBiz)
	e.f.addInvoice("in_first", cust, sub, 1900)
	e.invoicePaid("in_first", cust)

	// The referral is still pending: the rewards wait for the program.
	if n := e.count(`SELECT count(*) FROM billing_referral_rewards`); n != 0 {
		t.Fatalf("a pending referral earned %d rewards", n)
	}
	e.reconcile()
	if n := e.count(`SELECT count(*) FROM billing_referral_deferred`); n != 1 {
		t.Fatalf("%d deferred decisions", n)
	}
	e.setReferral(bob.ID, "qualified")
	e.reconcile()
	if n := e.count(`SELECT count(*) FROM billing_referral_deferred`); n != 0 {
		t.Fatalf("%d deferred decisions after qualifying", n)
	}

	if got := e.effTier(e.ann.ID); got != "business" {
		t.Fatalf("inviter's effective tier %s, want business (a month's grant)", got)
	}
	if e.tier(e.ann).Name == "business" {
		t.Fatal("the reward changed the inviter's base tier")
	}
	var ends int64
	if err := e.App.Store.Reader().QueryRowContext(ctx, `SELECT ends_at - starts_at FROM tier_grants WHERE user_id = ? AND source = 'referral'`,
		e.ann.ID).Scan(&ends); err != nil {
		t.Fatal(err)
	}
	if d := time.Duration(ends) * time.Millisecond; d < 28*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("grant of %v", d)
	}
	if b := e.balances(cust); len(b) != 1 || b[0] != -1900 {
		t.Fatalf("invited account's credit: %v", b)
	}

	// The same event again, and a later invoice: nothing more.
	e.invoicePaid("in_first", cust)
	e.f.addInvoice("in_second", cust, sub, 1900)
	e.invoicePaid("in_second", cust)
	if b := e.balances(cust); len(b) != 1 {
		t.Fatalf("credits after repeats: %v", b)
	}
	if n := e.count(`SELECT count(*) FROM billing_referral_rewards`); n != 2 {
		t.Fatalf("%d reward rows", n)
	}
	if n := e.count(`SELECT count(*) FROM tier_grants WHERE source = 'referral'`); n != 1 {
		t.Fatalf("%d referral grants", n)
	}

	// A refund of the qualifying invoice takes both back, once.
	refund := map[string]any{"id": "ch_first", "object": "charge", "customer": cust, "payment_intent": "pi_in_first",
		"amount": 1900, "amount_refunded": 600, "currency": "eur", "refunded": false}
	for range 2 {
		if code := e.event("", "charge.refunded", refund); code != http.StatusOK {
			t.Fatalf("charge.refunded: %d", code)
		}
	}
	if got := e.effTier(e.ann.ID); got == "business" {
		t.Fatal("the grant survived the refund")
	}
	if b := e.balances(cust); len(b) != 2 || b[1] != 1900 {
		t.Fatalf("credit not reversed once: %v", b)
	}
	if n := e.count(`SELECT count(*) FROM billing_referral_rewards WHERE state = 'revoked' AND reversal_txn <> '' AND kind = 'credit'`); n != 1 {
		t.Fatalf("reversal not recorded: %d", n)
	}
	// A refund of an invoice without rewards does nothing.
	if code := e.event("", "charge.refunded", map[string]any{"id": "ch_x", "object": "charge", "customer": cust,
		"payment_intent": "pi_in_second", "amount": 1900, "amount_refunded": 1900, "currency": "eur"}); code != http.StatusOK {
		t.Fatal(code)
	}
	if b := e.balances(cust); len(b) != 2 {
		t.Fatalf("an unrelated refund moved the balance: %v", b)
	}
}

// TestPaidReferralRules: a refused referral earns nothing; a founding
// inviter gets a credit of the founding monthly price; the yearly cap stops
// the inviter's rewards (the invited account still gets its own); a credit
// note revokes.
func TestPaidReferralRules(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	e.withFounding()
	annCust, _ := e.subscribe(e.c, "business", prodBiz) // ann is a founding customer

	// Refused (a self-referral): nothing.
	bob := e.User("bob@uplance.test", pw)
	cb := e.Login("bob@uplance.test", pw)
	e.invite(e.ann.ID, bob.ID, "refused")
	bc, bs := e.subscribe(cb, "business_pro", prodPro)
	e.f.addInvoice("in_bob", bc, bs, 4900)
	e.invoicePaid("in_bob", bc)
	if n := e.count(`SELECT count(*) FROM billing_referral_rewards`); n != 0 {
		t.Fatalf("a refused referral earned %d rewards", n)
	}

	// Carl pays Business Pro: ann (founding) gets 15 €, carl the Business monthly amount.
	carl := e.User("carl@uplance.test", pw)
	cc := e.Login("carl@uplance.test", pw)
	e.invite(e.ann.ID, carl.ID, "qualified")
	ccust, csub := e.subscribe(cc, "business_pro", prodPro)
	e.f.addInvoice("in_carl", ccust, csub, 4900)
	e.invoicePaid("in_carl", ccust)
	if b := e.balances(annCust); len(b) != 1 || b[0] != -1500 {
		t.Fatalf("founding inviter's credit: %v", b)
	}
	if b := e.balances(ccust); len(b) != 1 || b[0] != -1900 {
		t.Fatalf("Business Pro invitee's credit: %v (want the Business monthly amount)", b)
	}

	// A credit note on carl's invoice revokes both credits.
	if code := e.event("", "credit_note.created", map[string]any{"id": "cn_1", "object": "credit_note", "invoice": "in_carl", "amount": 4900}); code != http.StatusOK {
		t.Fatal(code)
	}
	if b := e.balances(annCust); len(b) != 2 || b[1] != 1500 {
		t.Fatalf("credit note: %v", b)
	}

	// The yearly cap: twelve rewards this year already.
	if err := e.App.Store.Write(ctx, func(tx *store.Tx) error {
		for i := range 12 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO billing_referral_rewards (referral_id, role, user_id, invoice_id, kind, state, created_at)
				VALUES (?, 'referrer', ?, 'in_old', 'grant', 'granted', ?)`, 1000+i, e.ann.ID, time.Now().Add(-time.Hour).UnixMilli()); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	dave := e.User("dave@uplance.test", pw)
	cd := e.Login("dave@uplance.test", pw)
	e.invite(e.ann.ID, dave.ID, "qualified")
	dcust, dsub := e.subscribe(cd, "business", prodBiz)
	e.f.addInvoice("in_dave", dcust, dsub, 1500)
	e.invoicePaid("in_dave", dcust)
	if b := e.balances(annCust); len(b) != 2 {
		t.Fatalf("over the yearly cap the inviter got: %v", b)
	}
	if b := e.balances(dcust); len(b) != 1 {
		t.Fatalf("the invitee lost its reward to the inviter's cap: %v", b)
	}
	if n := e.count(`SELECT count(*) FROM billing_referral_rewards WHERE invoice_id = 'in_dave' AND role = 'referrer' AND kind = 'none' AND reason = 'yearly_cap'`); n != 1 {
		t.Fatalf("cap not recorded: %d", n)
	}
}

// TestPaidReferralDisputeLost: a dispute that is won changes nothing; a lost
// one takes both rewards back.
func TestPaidReferralDisputeLost(t *testing.T) {
	e := start(t)
	bob := e.User("bob@uplance.test", pw)
	cb := e.Login("bob@uplance.test", pw)
	e.invite(e.ann.ID, bob.ID, "qualified")
	cust, sub := e.subscribe(cb, "business", prodBiz)
	e.f.addInvoice("in_first", cust, sub, 1900)
	e.invoicePaid("in_first", cust)
	if got := e.effTier(e.ann.ID); got != "business" {
		t.Fatalf("inviter's effective tier %s", got)
	}
	e.f.mu.Lock()
	e.f.charges["ch_d"] = map[string]any{"id": "ch_d", "object": "charge", "customer": cust, "payment_intent": "pi_in_first",
		"amount": 1900, "currency": "eur"}
	e.f.mu.Unlock()
	dispute := func(status string) {
		t.Helper()
		if code := e.event("", "charge.dispute.closed", map[string]any{"id": "du_" + status, "object": "dispute", "charge": "ch_d",
			"amount": 1900, "currency": "eur", "status": status}); code != http.StatusOK {
			t.Fatalf("charge.dispute.closed %s: %d", status, code)
		}
	}
	dispute("won")
	if got := e.effTier(e.ann.ID); got != "business" {
		t.Fatal("a won dispute took the grant")
	}
	if b := e.balances(cust); len(b) != 1 {
		t.Fatalf("a won dispute moved the balance: %v", b)
	}
	dispute("lost")
	if got := e.effTier(e.ann.ID); got == "business" {
		t.Fatal("the grant survived the lost dispute")
	}
	if b := e.balances(cust); len(b) != 2 || b[1] != 1900 {
		t.Fatalf("credit not reversed: %v", b)
	}
	if n := e.count(`SELECT count(*) FROM billing_referral_rewards WHERE state = 'revoked' AND reason = 'dispute_lost'`); n != 2 {
		t.Fatalf("%d rewards revoked for the dispute", n)
	}
}

// TestPaidReferralReversesOnlyUnusedCredit: taking a credit reward back
// reverses only what is still unused on the customer balance, so the
// customer never pays more; what was reversed is recorded, and a repeated
// event posts nothing more.
func TestPaidReferralReversesOnlyUnusedCredit(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	annCust, _ := e.subscribe(e.c, "business", prodBiz) // ann pays: her reward is a credit
	bob := e.User("bob@uplance.test", pw)
	cb := e.Login("bob@uplance.test", pw)
	e.invite(e.ann.ID, bob.ID, "qualified")
	cust, sub := e.subscribe(cb, "business", prodBiz)
	e.f.addInvoice("in_first", cust, sub, 1900)
	e.invoicePaid("in_first", cust)
	if b := e.balances(annCust); len(b) != 1 || b[0] != -1900 {
		t.Fatalf("inviter's credit: %v", b)
	}
	// Stripe set 1300 of ann's credit off against her next invoice, and all
	// of bob's.
	e.f.mu.Lock()
	e.f.applied[annCust] = 1300
	e.f.applied[cust] = 1900
	e.f.mu.Unlock()
	refund := map[string]any{"id": "ch_first", "object": "charge", "customer": cust, "payment_intent": "pi_in_first",
		"amount": 1900, "amount_refunded": 1900, "currency": "eur", "refunded": true}
	for range 2 {
		if code := e.event("", "charge.refunded", refund); code != http.StatusOK {
			t.Fatalf("charge.refunded: %d", code)
		}
	}
	if b := e.balances(annCust); len(b) != 2 || b[1] != 600 {
		t.Fatalf("inviter: want only the unused 600 reversed, got %v", b)
	}
	if b := e.balances(cust); len(b) != 1 {
		t.Fatalf("invited account: a fully used credit was reversed: %v", b)
	}
	var annBack, bobBack int64
	if err := e.App.Store.Reader().QueryRowContext(ctx, `SELECT
		(SELECT reversed_amount FROM billing_referral_rewards WHERE role = 'referrer' AND state = 'revoked'),
		(SELECT reversed_amount FROM billing_referral_rewards WHERE role = 'referred' AND state = 'revoked' AND reversal_txn = '')`).Scan(&annBack, &bobBack); err != nil {
		t.Fatal(err)
	}
	if annBack != 600 || bobBack != 0 {
		t.Fatalf("recorded reversals: inviter %d, invited %d", annBack, bobBack)
	}
}

// TestPaidReferralReversalLeavesOtherCredit: credit that came after the
// reward (here a credit note to the balance) is not the reward's: a reward
// already used is not taken back out of it.
func TestPaidReferralReversalLeavesOtherCredit(t *testing.T) {
	e := start(t)
	annCust, _ := e.subscribe(e.c, "business", prodBiz)
	bob := e.User("bob@uplance.test", pw)
	cb := e.Login("bob@uplance.test", pw)
	e.invite(e.ann.ID, bob.ID, "qualified")
	cust, sub := e.subscribe(cb, "business", prodBiz)
	e.f.addInvoice("in_first", cust, sub, 1900)
	e.invoicePaid("in_first", cust)
	// Ann's reward paid her next invoice; later she got 2500 back as a
	// credit note to her balance. Bob's reward is unused, and he also got a
	// credit note of 500.
	e.f.mu.Lock()
	e.f.applied[annCust] = 1900
	e.f.balance = append(e.f.balance, fakeBalance{ID: "cbtxn_cn_ann", Customer: annCust, Amount: -2500, Currency: "eur"},
		fakeBalance{ID: "cbtxn_cn_bob", Customer: cust, Amount: -500, Currency: "eur"})
	e.f.mu.Unlock()
	refund := map[string]any{"id": "ch_first", "object": "charge", "customer": cust, "payment_intent": "pi_in_first",
		"amount": 1900, "amount_refunded": 1900, "currency": "eur", "refunded": true}
	if code := e.event("", "charge.refunded", refund); code != http.StatusOK {
		t.Fatalf("charge.refunded: %d", code)
	}
	if b := e.balances(annCust); len(b) != 2 {
		t.Fatalf("inviter: a used reward was taken out of other credit: %v", b)
	}
	if b := e.balances(cust); len(b) != 3 || b[2] != 1900 {
		t.Fatalf("invited account: want the unused 1900 reversed, got %v", b)
	}
}

// TestPaidReferralRefundRetriedOnStripeError: when Stripe cannot tell which
// invoice a refunded charge paid, the event fails (Stripe retries it) and is
// not recorded as done; the retry takes the rewards back, once.
func TestPaidReferralRefundRetriedOnStripeError(t *testing.T) {
	e := start(t)
	e.Admin("root@uplance.test", pw)
	bob := e.User("bob@uplance.test", pw)
	cb := e.Login("bob@uplance.test", pw)
	e.invite(e.ann.ID, bob.ID, "qualified")
	cust, sub := e.subscribe(cb, "business", prodBiz)
	e.f.addInvoice("in_first", cust, sub, 1900)
	e.invoicePaid("in_first", cust)
	refund := map[string]any{"id": "ch_first", "object": "charge", "customer": cust, "payment_intent": "pi_in_first",
		"amount": 1900, "amount_refunded": 1900, "currency": "eur", "refunded": true}
	e.f.fail("GET /v1/invoice_payments", http.StatusInternalServerError)
	if code := e.event("evt_refund_retry", "charge.refunded", refund); code == http.StatusOK {
		t.Fatal("a Stripe error acknowledged the refund event")
	}
	if got := e.effTier(e.ann.ID); got != "business" {
		t.Fatalf("inviter's tier after the failed event: %s", got)
	}
	if n := e.count(`SELECT count(*) FROM billing_events WHERE event_id = 'evt_refund_retry'`); n != 0 {
		t.Fatal("the failed event was recorded as done")
	}
	e.f.fail("GET /v1/invoice_payments", 0)
	for range 2 {
		if code := e.event("evt_refund_retry", "charge.refunded", refund); code != http.StatusOK {
			t.Fatalf("retry: HTTP %d", code)
		}
	}
	if got := e.effTier(e.ann.ID); got == "business" {
		t.Fatal("the retry did not take the grant back")
	}
	if b := e.balances(cust); len(b) != 2 || b[1] != 1900 {
		t.Fatalf("credit not reversed once: %v", b)
	}
	// The failed attempt, its retry and another event about the same refund
	// tell the admins once; a further refund of the charge is news again.
	if code := e.event("evt_refund_again", "charge.refunded", refund); code != http.StatusOK {
		t.Fatalf("same refund again: HTTP %d", code)
	}
	if n := e.audits("billing.risk"); n != 1 {
		t.Fatalf("risk audits after retries: %d, want 1", n)
	}
	refund["amount_refunded"] = 1950
	if code := e.event("evt_refund_more", "charge.refunded", refund); code != http.StatusOK {
		t.Fatalf("further refund: HTTP %d", code)
	}
	if n := e.audits("billing.risk"); n != 2 {
		t.Fatalf("risk audits after a further refund: %d, want 2", n)
	}
	deadline := time.Now().Add(5 * time.Second)
	for e.count(`SELECT count(*) FROM notify_alerts WHERE kind = 'billing.risk'`) < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := e.count(`SELECT count(*) FROM notify_alerts WHERE kind = 'billing.risk'`); n != 2 {
		t.Fatalf("admin alerts = %d, want 2", n)
	}
}

// TestPaidReferralNoRewardOnReversedPayment: an invoice whose payment was
// refunded before the rewards were decided earns nothing, whether the
// refund webhook came first (recorded) or only Stripe shows it.
func TestPaidReferralNoRewardOnReversedPayment(t *testing.T) {
	e := start(t)
	bob := e.User("bob@uplance.test", pw)
	cb := e.Login("bob@uplance.test", pw)
	e.invite(e.ann.ID, bob.ID, "qualified")
	cust, sub := e.subscribe(cb, "business", prodBiz)
	e.f.addInvoice("in_first", cust, sub, 1900)
	// The refund webhook arrives before invoice.paid is handled.
	if code := e.event("", "charge.refunded", map[string]any{"id": "ch_first", "object": "charge", "customer": cust,
		"payment_intent": "pi_in_first", "amount": 1900, "amount_refunded": 1900, "currency": "eur", "refunded": true}); code != http.StatusOK {
		t.Fatalf("charge.refunded: %d", code)
	}
	e.invoicePaid("in_first", cust)
	if n := e.count(`SELECT count(*) FROM billing_referral_rewards`); n != 0 {
		t.Fatalf("a refunded invoice earned %d rewards", n)
	}
	if got := e.effTier(e.ann.ID); got == "business" {
		t.Fatal("the inviter got a grant for a refunded invoice")
	}

	// Carl's refund is only visible in Stripe (its webhook not handled yet).
	carl := e.User("carl@uplance.test", pw)
	cc := e.Login("carl@uplance.test", pw)
	e.invite(e.ann.ID, carl.ID, "qualified")
	ccust, csub := e.subscribe(cc, "business", prodBiz)
	e.f.addInvoice("in_carl", ccust, csub, 1900)
	e.f.mu.Lock()
	e.f.charges["ch_carl"] = map[string]any{"id": "ch_carl", "object": "charge", "customer": ccust, "payment_intent": "pi_in_carl",
		"amount": 1900, "amount_refunded": 1900, "currency": "eur", "refunded": true}
	e.f.mu.Unlock()
	e.invoicePaid("in_carl", ccust)
	if n := e.count(`SELECT count(*) FROM billing_referral_rewards`); n != 0 {
		t.Fatalf("an invoice refunded in Stripe earned %d rewards", n)
	}
	if n := e.count(`SELECT count(*) FROM billing_reversed_invoices WHERE invoice_id IN ('in_first', 'in_carl')`); n != 2 {
		t.Fatalf("%d reversed invoices recorded", n)
	}
}

// TestPaidReferralRevokedLater: a referral the program refuses before it
// was confirmed earns nothing; one revoked after its rewards were given
// (abuse found later) loses them like after a refund: the grant ends, the
// unused credit is reversed.
func TestPaidReferralRevokedLater(t *testing.T) {
	e := start(t)
	// Refused while pending: the deferred decision is dropped.
	bob := e.User("bob@uplance.test", pw)
	cb := e.Login("bob@uplance.test", pw)
	e.invite(e.ann.ID, bob.ID, "pending")
	bcust, bsub := e.subscribe(cb, "business", prodBiz)
	e.f.addInvoice("in_bob", bcust, bsub, 1900)
	e.invoicePaid("in_bob", bcust)
	e.setReferral(bob.ID, "refused")
	e.reconcile()
	if n := e.count(`SELECT count(*) FROM billing_referral_rewards`) + e.count(`SELECT count(*) FROM billing_referral_deferred`); n != 0 {
		t.Fatalf("a refused referral left %d rows", n)
	}

	// Revoked after the rewards were given.
	carl := e.User("carl@uplance.test", pw)
	cc := e.Login("carl@uplance.test", pw)
	e.invite(e.ann.ID, carl.ID, "qualified")
	ccust, csub := e.subscribe(cc, "business", prodBiz)
	e.f.addInvoice("in_carl", ccust, csub, 1900)
	e.invoicePaid("in_carl", ccust)
	if got := e.effTier(e.ann.ID); got != "business" {
		t.Fatalf("inviter's effective tier %s", got)
	}
	e.setReferral(carl.ID, "revoked")
	for range 2 {
		e.reconcile()
	}
	if got := e.effTier(e.ann.ID); got == "business" {
		t.Fatal("the grant survived the revoked referral")
	}
	if b := e.balances(ccust); len(b) != 2 || b[1] != 1900 {
		t.Fatalf("credit not reversed once: %v", b)
	}
	if n := e.count(`SELECT count(*) FROM billing_referral_rewards WHERE state = 'revoked' AND reason = 'referral_revoked'`); n != 2 {
		t.Fatalf("%d rewards revoked for the referral", n)
	}
}

// TestPaidReferralFoundingInviteeEarlyInvoice: Stripe often delivers
// invoice.paid before checkout.session.completed, which is what links the
// founding place to the subscription. The invited account's credit is still
// the founding monthly price it pays, not the normal Business price.
func TestPaidReferralFoundingInviteeEarlyInvoice(t *testing.T) {
	e := start(t)
	e.withFounding()
	bob := e.User("bob@uplance.test", pw)
	cb := e.Login("bob@uplance.test", pw)
	e.invite(e.ann.ID, bob.ID, "qualified")
	s := e.buy(cb, "business", "month")
	cust, sub := e.f.complete(s.ID, "paid", "active", prodBiz, "month")
	e.f.addInvoice("in_early", cust, sub, 1500)
	e.invoicePaid("in_early", cust)
	if code := e.sessionEvent("checkout.session.completed", s); code != http.StatusOK {
		t.Fatalf("checkout.session.completed: HTTP %d", code)
	}
	if b := e.balances(cust); len(b) != 1 || b[0] != -1500 {
		t.Fatalf("founding invitee's credit: %v (want the founding monthly price)", b)
	}
}
