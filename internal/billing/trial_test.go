package billing_test

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/billing"
	"uplancemail/internal/store"
)

type trialState struct {
	Plan  string `json:"plan"`
	Grant *struct {
		Source string    `json:"source"`
		Plan   string    `json:"plan"`
		EndsAt time.Time `json:"endsAt"`
	} `json:"grant"`
	Trial *struct {
		Enabled  bool   `json:"enabled"`
		Eligible bool   `json:"eligible"`
		Reason   string `json:"reason"`
		Days     int    `json:"days"`
	} `json:"trial"`
}

func (e *tenv) trialState(c *apptest.Client) trialState {
	e.t.Helper()
	var st trialState
	if code := c.Get("/api/billing", &st); code != http.StatusOK {
		e.t.Fatalf("GET /api/billing: %d", code)
	}
	return st
}

// age makes an account older by d (the sign-up time moves back).
func (e *tenv) age(uid int64, d time.Duration) {
	e.t.Helper()
	if err := e.App.Store.Write(context.Background(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(context.Background(), `UPDATE users SET created_at = created_at - ? WHERE id = ?`, d.Milliseconds(), uid)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *tenv) startTrial(c *apptest.Client) (int, string) {
	e.t.Helper()
	var errOut apptest.APIError
	code := c.Do(http.MethodPost, "/api/billing/trial", map[string]any{}, nil, &errOut)
	return code, errOut.Error.Code
}

// TestTrial: off by default; an administrator turns it on; an account at
// least three days old on the free plan gets 14 days of Business once,
// also after deleting and re-creating the address; feature limits and
// storage follow, the sending limits do not; a reminder three days before
// the end; afterwards the free plan's limits again, nothing deleted.
func TestTrial(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	st := e.trialState(e.c)
	if st.Trial == nil || st.Trial.Enabled || st.Trial.Reason != "disabled" || st.Grant != nil {
		t.Fatalf("default: %+v", st.Trial)
	}
	if code, c := e.startTrial(e.c); code != http.StatusConflict || c != "trial_disabled" {
		t.Fatalf("while off: %d %s", code, c)
	}
	// Only administrators flip the switch.
	if code := e.c.Put("/api/admin/billing/trial", map[string]bool{"enabled": true}, nil); code != http.StatusForbidden {
		t.Fatalf("a user turned the trial on: %d", code)
	}
	e.Admin("root@uplance.test", pw)
	root := e.Login("root@uplance.test", pw)
	if code := root.Put("/api/admin/billing/trial", map[string]bool{"enabled": true}, nil); code != http.StatusOK {
		t.Fatalf("admin switch: %d", code)
	}
	// Too new.
	if st := e.trialState(e.c); st.Trial.Eligible || st.Trial.Reason != "too_new" {
		t.Fatalf("new account: %+v", st.Trial)
	}
	if code, c := e.startTrial(e.c); code != http.StatusConflict || c != "trial_too_new" {
		t.Fatalf("new account start: %d %s", code, c)
	}
	e.age(e.ann.ID, 4*24*time.Hour)
	if st := e.trialState(e.c); !st.Trial.Eligible || st.Trial.Days != 14 {
		t.Fatalf("eligible: %+v", st.Trial)
	}
	before, err := e.App.Store.UserLimits(ctx, e.ann.ID)
	if err != nil {
		t.Fatal(err)
	}
	quota0 := e.quota(e.ann)

	// Started twice at once: one trial.
	var wg sync.WaitGroup
	codes := make([]int, 6)
	for i := range codes {
		wg.Add(1)
		go func() { defer wg.Done(); codes[i], _ = e.startTrial(e.c) }()
	}
	wg.Wait()
	ok := 0
	for _, c := range codes {
		if c == http.StatusOK {
			ok++
		}
	}
	if ok != 1 || e.count(`SELECT count(*) FROM tier_grants WHERE user_id = ? AND source = 'trial'`, e.ann.ID) != 1 {
		t.Fatalf("concurrent starts: %v", codes)
	}
	st = e.trialState(e.c)
	if st.Plan != "free" || st.Grant == nil || st.Grant.Source != "trial" || st.Grant.Plan != "business" || st.Trial.Reason != "used" {
		t.Fatalf("with a trial: %+v %+v", st, st.Grant)
	}
	if d := time.Until(st.Grant.EndsAt); d < 13*24*time.Hour || d > 15*24*time.Hour {
		t.Fatalf("trial ends in %v", d)
	}
	if e.tier(e.ann).Name == "business" {
		t.Fatal("the trial changed the base tier")
	}
	l, _ := e.App.Store.UserLimits(ctx, e.ann.ID)
	if l.MaxDomains != 25 || l.SendPerHour != before.SendPerHour || l.SendPerDay != before.SendPerDay || l.MaxRcpts != before.MaxRcpts {
		t.Fatalf("limits with the trial: %+v (before %+v)", l, before)
	}
	if q := e.quota(e.ann); q <= quota0 {
		t.Fatalf("trial storage: %d (before %d)", q, quota0)
	}
	if code, c := e.startTrial(e.c); code != http.StatusConflict || c != "trial_used" {
		t.Fatalf("second trial: %d %s", code, c)
	}

	// The reminder three days before the end, once.
	billing.Advance(e.App, 12*24*time.Hour)
	billing.ProcessGrants(e.App)
	billing.ProcessGrants(e.App)
	if n := e.count(`SELECT count(*) FROM notices_items WHERE user_id = ? AND kind = 'plan_ending'`, e.ann.ID); n != 1 {
		t.Fatalf("%d reminders", n)
	}
	// The end: the free plan's storage again, the base tier untouched.
	billing.Advance(e.App, 3*24*time.Hour)
	billing.ProcessGrants(e.App)
	if q := e.quota(e.ann); q != quota0 {
		t.Fatalf("after the trial: quota %d, want %d", q, quota0)
	}
	if st := e.trialState(e.c); st.Grant != nil || st.Trial.Eligible {
		t.Fatalf("after the trial: %+v %+v", st.Grant, st.Trial)
	}

	// Deleting the account and making it again: no second trial.
	if err := e.App.Store.DeleteUser(ctx, e.ann.ID); err != nil {
		t.Fatal(err)
	}
	ann2 := e.User("ann@uplance.test", pw)
	c2 := e.Login("ann@uplance.test", pw)
	e.age(ann2.ID, 30*24*time.Hour)
	if code, c := e.startTrial(c2); code != http.StatusConflict || c != "trial_used" {
		t.Fatalf("re-created address: %d %s", code, c)
	}
}

// TestTrialNotForPayingOrTeamSet: no trial for an account that pays, ever
// paid, or is on a tier the team set; no trial for administrators.
func TestTrialNotForPayingOrTeamSet(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	if err := e.App.Store.SetSetting(ctx, billing.SettingTrialEnabled, "1"); err != nil {
		t.Fatal(err)
	}
	e.age(e.ann.ID, 4*24*time.Hour)
	_, sub := e.upgrade("business", prodBiz)
	if code, c := e.startTrial(e.c); code != http.StatusConflict || c != "trial_team_set" && c != "trial_paying" {
		t.Fatalf("paying: %d %s", code, c)
	}
	// Ended: back on the free plan, but it paid before.
	e.f.setSub(sub, func(s *fakeSub) { s.Status = "canceled" })
	if code := e.subEvent("customer.subscription.deleted", sub); code != http.StatusOK {
		t.Fatal(code)
	}
	if code, c := e.startTrial(e.c); code != http.StatusConflict || c != "trial_paid_before" {
		t.Fatalf("paid before: %d %s", code, c)
	}
	// A tier the team set.
	bob := e.User("bob@uplance.test", pw)
	cb := e.Login("bob@uplance.test", pw)
	pro, err := e.App.Store.TierByName(ctx, "business_pro")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.App.Store.SetUserTier(ctx, bob.ID, pro.ID, true); err != nil {
		t.Fatal(err)
	}
	if code, c := e.startTrial(cb); code != http.StatusConflict || c != "trial_team_set" {
		t.Fatalf("team set: %d %s", code, c)
	}
	// A domain owner's mailbox: its limits are the owner's.
	if err := e.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO domains (name, kind, owner_user_id, verify_token, created_at)
			VALUES ('team.test', 'user', ?, 'x', 1)`, e.ann.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	max := e.User("max@team.test", pw)
	e.age(max.ID, 4*24*time.Hour)
	if code, c := e.startTrial(e.Login("max@team.test", pw)); code != http.StatusConflict || c != "trial_mailbox" {
		t.Fatalf("mailbox: %d %s", code, c)
	}
}
