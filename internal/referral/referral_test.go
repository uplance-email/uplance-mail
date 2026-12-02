package referral_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	_ "uplancemail/internal/accounts"
	"uplancemail/internal/apptest"
	"uplancemail/internal/crypt"
	"uplancemail/internal/httpapi"
	_ "uplancemail/internal/logs"
	"uplancemail/internal/referral"
	"uplancemail/internal/store"
)

const pw = "correct horse battery"

const gib = referral.GiB

func start(t *testing.T) *apptest.Env {
	t.Helper()
	env := apptest.Start(t)
	env.Domain("uplance.test")
	// Many sign-ups from 127.0.0.1 in one test.
	if err := env.App.Store.SetSetting(context.Background(), "accounts.signup.per_ip_day", "1000"); err != nil {
		t.Fatal(err)
	}
	return env
}

// signup makes an account like the sign-up page; c may be a client that is
// signed in already (nil = a fresh browser).
func signup(t *testing.T, env *apptest.Env, c *apptest.Client, local, code, recovery string) *store.User {
	t.Helper()
	var cfg struct {
		KDF json.RawMessage `json:"kdf"`
	}
	if st := env.Client().Get("/api/auth/signup/config", &cfg); st != http.StatusOK {
		t.Fatalf("signup config: HTTP %d", st)
	}
	salt := crypt.NewSalt()
	body := map[string]any{"localPart": local, "domain": "uplance.test", "acceptTerms": true,
		"authKey": env.AuthKey(pw, salt, cfg.KDF), "salt": salt, "kdf": cfg.KDF,
		"referralCode": code, "recoveryEmail": recovery}
	if c == nil {
		c = env.Client()
	}
	var sess httpapi.SessionDTO
	var e apptest.APIError
	if st := c.Do(http.MethodPost, "/api/auth/signup", body, &sess, &e); st != http.StatusOK {
		t.Fatalf("signup %s: HTTP %d %+v", local, st, e)
	}
	u, err := env.App.Store.UserByEmail(context.Background(), local+"@uplance.test")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func exec(t *testing.T, env *apptest.Env, q string, args ...any) {
	t.Helper()
	ctx := context.Background()
	if err := env.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, q, args...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// age makes an account look days old; used = it was active a day after the
// sign-up.
func age(t *testing.T, env *apptest.Env, u *store.User, days int, used bool) {
	t.Helper()
	created := time.Now().Add(-time.Duration(days) * 24 * time.Hour).UnixMilli()
	seen := created
	if used {
		seen = created + int64(48*time.Hour/time.Millisecond)
	}
	exec(t, env, `UPDATE users SET created_at = ?, last_login_at = ? WHERE id = ?`, created, seen, u.ID)
	exec(t, env, `UPDATE sessions SET last_seen_at = ? WHERE user_id = ?`, seen, u.ID)
}

func userCreated(t *testing.T, env *apptest.Env, u *store.User) int64 {
	t.Helper()
	var ms int64
	if err := env.App.Store.Reader().QueryRow(`SELECT created_at FROM users WHERE id = ?`, u.ID).Scan(&ms); err != nil {
		t.Fatal(err)
	}
	return ms
}

func status(t *testing.T, env *apptest.Env, u *store.User) (string, string) {
	t.Helper()
	var s, r string
	if err := env.App.Store.Reader().QueryRow(`SELECT status, reason FROM referral_referrals WHERE referred_id = ?`, u.ID).Scan(&s, &r); err != nil {
		return "", ""
	}
	return s, r
}

func quota(t *testing.T, env *apptest.Env, u *store.User) int64 {
	t.Helper()
	got, err := env.App.Store.UserByID(context.Background(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	return got.QuotaBytes
}

func evaluate(t *testing.T, env *apptest.Env) referral.Result {
	t.Helper()
	res, err := referral.Evaluate(env.App, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func myCode(t *testing.T, c *apptest.Client) referral.DTO {
	t.Helper()
	var d referral.DTO
	if st := c.Post("/api/referral/code", nil, &d); st != http.StatusOK || len(d.Code) != referral.CodeLen {
		t.Fatalf("new code: HTTP %d %+v", st, d)
	}
	return d
}

func TestCodeAndLink(t *testing.T) {
	env := start(t)
	env.User("alice@uplance.test", pw)
	a := env.Login("alice@uplance.test", pw)
	var d referral.DTO
	if st := a.Get("/api/referral", &d); st != http.StatusOK || !d.Available || d.Code != "" ||
		d.ReferrerBytes != gib || d.ReferredBytes != gib || d.CapBytes != 10*gib || d.QualifyDays != 14 {
		t.Fatalf("before a code: HTTP %d %+v", st, d)
	}
	first := myCode(t, a)
	if env.Cfg.PublicURL != "" && !strings.HasSuffix(first.Link, "/r/"+first.Code) {
		t.Fatalf("link: %q", first.Link)
	}
	second := myCode(t, a)
	if second.Code == first.Code {
		t.Fatal("a new code must differ")
	}
	// The old code stops working: a sign-up with it is not recorded, one
	// with the new code (any case) is.
	old := signup(t, env, nil, "withold", first.Code, "")
	cur := signup(t, env, nil, "withnew", strings.ToLower(second.Code), "")
	if s, _ := status(t, env, old); s != "" {
		t.Fatalf("old code recorded: %q", s)
	}
	if s, _ := status(t, env, cur); s != referral.StatusPending {
		t.Fatalf("new code: %q", s)
	}
	// There is no public check of a code.
	if st := env.Client().Get("/api/public/referral/"+second.Code, nil); st != http.StatusNotFound {
		t.Fatalf("public check: HTTP %d", st)
	}
	// New codes per hour: 10, taken at once (two were made above).
	for i := range 8 {
		if st := a.Post("/api/referral/code", nil, nil); st != http.StatusOK {
			t.Fatalf("code %d: HTTP %d", i+3, st)
		}
	}
	if st := a.Post("/api/referral/code", nil, nil); st != http.StatusTooManyRequests {
		t.Fatalf("11th code: HTTP %d", st)
	}
	if n := referral.NormalizeCode(" ab-cd 2345 "); n != "ABCD2345" {
		t.Fatalf("normalize: %q", n)
	}
	if referral.NormalizeCode("ABCD0123") != "" {
		t.Fatal("0 and 1 are not in the alphabet")
	}
}

func TestQualification(t *testing.T) {
	env := start(t)
	alice := env.User("alice@uplance.test", pw)
	a := env.Login("alice@uplance.test", pw)
	code := myCode(t, a).Code
	base := quota(t, env, alice)

	// An unknown code makes the account and nothing else.
	nobody := signup(t, env, nil, "stranger", "ZZZZZZZZ", "")
	if s, _ := status(t, env, nobody); s != "" {
		t.Fatalf("unknown code recorded: %q", s)
	}

	bob := signup(t, env, nil, "bob", code, "")
	if s, _ := status(t, env, bob); s != referral.StatusPending {
		t.Fatalf("bob: %q", s)
	}
	var d referral.DTO
	a.Get("/api/referral", &d)
	if d.Pending != 1 || d.Qualified != 0 {
		t.Fatalf("counts: %+v", d)
	}

	// Too young.
	age(t, env, bob, 13, true)
	evaluate(t, env)
	if s, _ := status(t, env, bob); s != referral.StatusPending {
		t.Fatalf("13 days: %q", s)
	}
	// Old enough but never used after the sign-up day.
	age(t, env, bob, 15, false)
	evaluate(t, env)
	if s, _ := status(t, env, bob); s != referral.StatusPending {
		t.Fatalf("unused: %q", s)
	}
	// A message put into the Sent folder (moved or appended) is no use.
	ctx := context.Background()
	sent, err := env.App.Store.MailboxBySpecialUse(ctx, bob.ID, "sent")
	if err != nil {
		t.Fatal(err)
	}
	raw := "From: bob@uplance.test\r\nTo: x@example.org\r\nSubject: hi\r\nMessage-ID: <s1@uplance.test>\r\n\r\nhi\r\n"
	if _, err := env.App.Store.AppendRaw(ctx, store.AppendParams{MailboxID: sent.ID}, strings.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	evaluate(t, env)
	if s, _ := status(t, env, bob); s != referral.StatusPending {
		t.Fatalf("Sent folder counted: %q", s)
	}
	// Mail submitted on the sign-up day (the delivery log's daily count)
	// is no use either, mail on a later day is.
	created := time.UnixMilli(userCreated(t, env, bob)).UTC()
	exec(t, env, `INSERT INTO logs_daily (user_id, day, sent) VALUES (?, ?, 3)`, bob.ID, created.Format(time.DateOnly))
	exec(t, env, `INSERT INTO logs_daily (user_id, day, sent) VALUES (?, ?, 1)`, bob.ID, created.Add(24*time.Hour).Format(time.DateOnly))
	evaluate(t, env)
	if s, _ := status(t, env, bob); s != referral.StatusPending {
		t.Fatalf("mail within the first 24 hours counted: %q", s)
	}
	exec(t, env, `INSERT INTO logs_daily (user_id, day, sent) VALUES (?, ?, 1)`, bob.ID, created.Add(48*time.Hour).Format(time.DateOnly))
	bobBase := quota(t, env, bob)
	if res := evaluate(t, env); res.Qualified != 1 {
		t.Fatalf("mail on a later day: %+v", res)
	}
	// Back to pending for the rest of the walk through.
	exec(t, env, `DELETE FROM logs_daily WHERE user_id = ?`, bob.ID)
	if err := env.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.AddQuotaBonus(ctx, bob.ID, -gib)
		if err == nil {
			_, err = tx.AddQuotaBonus(ctx, alice.ID, -gib)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	exec(t, env, `UPDATE referral_referrals SET status = 'pending', referrer_bonus = 0, referred_bonus = 0 WHERE referred_id = ?`, bob.ID)
	// Suspended: waits.
	age(t, env, bob, 15, true)
	exec(t, env, `UPDATE users SET status = 'suspended' WHERE id = ?`, bob.ID)
	evaluate(t, env)
	if s, _ := status(t, env, bob); s != referral.StatusPending {
		t.Fatalf("suspended: %q", s)
	}
	exec(t, env, `UPDATE users SET status = 'active' WHERE id = ?`, bob.ID)
	if res := evaluate(t, env); res.Qualified != 1 {
		t.Fatalf("result: %+v", res)
	}
	if s, _ := status(t, env, bob); s != referral.StatusQualified {
		t.Fatalf("used: %q", s)
	}
	if quota(t, env, alice) != base+gib || quota(t, env, bob) != bobBase+gib {
		t.Fatalf("quotas: alice %d (base %d), bob %d (base %d)", quota(t, env, alice), base, quota(t, env, bob), bobBase)
	}
	a.Get("/api/referral", &d)
	if d.Pending != 0 || d.Qualified != 1 || d.EarnedBytes != gib {
		t.Fatalf("counts after: %+v", d)
	}
	var bd referral.DTO
	bc := env.LoginV2("bob@uplance.test", pw)
	if bc.Get("/api/referral", &bd); bd.ReceivedBytes != gib {
		t.Fatalf("bob's view: %+v", bd)
	}
	// Nothing in the referrer's view names bob.
	view := fmt.Sprintf("%+v", d)
	if strings.Contains(view, "bob") {
		t.Fatalf("referrer sees who signed up: %s", view)
	}

	// The bonus survives a plan change.
	plus := &store.Tier{Name: "plus", QuotaBytes: 50 * gib, SendPerHour: -1, SendPerDay: -1, MaxRcpts: 100, MaxDomains: -1, MaxAliases: 10}
	if err := env.App.Store.SaveTier(ctx, plus); err != nil {
		t.Fatal(err)
	}
	if err := env.App.Store.SetUserTier(ctx, alice.ID, plus.ID, true); err != nil {
		t.Fatal(err)
	}
	if q := quota(t, env, alice); q != 51*gib {
		t.Fatalf("after plan change: %d", q)
	}

	// Suspended for abuse after qualifying: both bonuses are taken back.
	exec(t, env, `UPDATE users SET status = 'suspended' WHERE id = ?`, bob.ID)
	if res := evaluate(t, env); res.Revoked != 1 {
		t.Fatalf("revoke result: %+v", res)
	}
	if s, r := status(t, env, bob); s != referral.StatusRevoked || r != referral.ReasonSuspended {
		t.Fatalf("after suspension: %q %q", s, r)
	}
	if quota(t, env, alice) != 50*gib || quota(t, env, bob) != bobBase {
		t.Fatalf("quotas after revoke: %d %d", quota(t, env, alice), quota(t, env, bob))
	}
}

func TestCapAndExpiry(t *testing.T) {
	env := start(t)
	ctx := context.Background()
	alice := env.User("alice@uplance.test", pw)
	a := env.Login("alice@uplance.test", pw)
	code := myCode(t, a).Code
	base := quota(t, env, alice)
	if err := env.App.Store.SetSetting(ctx, referral.SettingReferrerCap, fmt.Sprint(gib+gib/2)); err != nil {
		t.Fatal(err)
	}
	var users []*store.User
	for i := range 3 {
		u := signup(t, env, nil, fmt.Sprintf("friend%d", i), code, "")
		age(t, env, u, 20, true)
		users = append(users, u)
	}
	if res := evaluate(t, env); res.Qualified != 3 {
		t.Fatalf("result: %+v", res)
	}
	if q := quota(t, env, alice); q != base+gib+gib/2 {
		t.Fatalf("cap: alice has %d over base", q-base)
	}
	for _, u := range users {
		if s, _ := status(t, env, u); s != referral.StatusQualified {
			t.Fatalf("over the cap still qualifies: %q", s)
		}
	}

	// Never used: refused after qualify days + 90.
	late := signup(t, env, nil, "late", code, "")
	age(t, env, late, 200, false)
	exec(t, env, `UPDATE referral_referrals SET created_at = ? WHERE referred_id = ?`,
		time.Now().Add(-200*24*time.Hour).UnixMilli(), late.ID)
	evaluate(t, env)
	if s, r := status(t, env, late); s != referral.StatusRefused || r != referral.ReasonExpired {
		t.Fatalf("expired: %q %q", s, r)
	}
}

func TestSelfReferral(t *testing.T) {
	env := start(t)
	ctx := context.Background()
	alice := env.User("alice@uplance.test", pw)
	a := env.Login("alice@uplance.test", pw)
	code := myCode(t, a).Code

	// Signed up in the browser that is signed in to the referrer.
	same := signup(t, env, env.Login("alice@uplance.test", pw), "second", code, "")
	if s, r := status(t, env, same); s != referral.StatusRefused || r != referral.ReasonSameBrowser {
		t.Fatalf("same browser: %q %q", s, r)
	}
	// The referrer's recovery address.
	exec(t, env, `UPDATE users SET recovery_email = 'me@elsewhere.test' WHERE id = ?`, alice.ID)
	rec := signup(t, env, nil, "third", code, "Me@Elsewhere.test")
	if s, r := status(t, env, rec); s != referral.StatusRefused || r != referral.ReasonSameRecovery {
		t.Fatalf("same recovery: %q %q", s, r)
	}
	// Sign-ups per referrer and day.
	if err := env.App.Store.SetSetting(ctx, referral.SettingPerReferrerDay, "1"); err != nil {
		t.Fatal(err)
	}
	ok := signup(t, env, nil, "fourth", code, "")
	over := signup(t, env, nil, "fifth", code, "")
	if s, _ := status(t, env, ok); s != referral.StatusPending {
		t.Fatalf("first of the day: %q", s)
	}
	if s, r := status(t, env, over); s != referral.StatusRefused || r != referral.ReasonRate {
		t.Fatalf("over the limit: %q %q", s, r)
	}
	// Refused ones are not counted for the referrer, and never qualify.
	var d referral.DTO
	a.Get("/api/referral", &d)
	if d.Pending != 1 {
		t.Fatalf("counts: %+v", d)
	}
	age(t, env, same, 20, true)
	evaluate(t, env)
	if s, _ := status(t, env, same); s != referral.StatusRefused {
		t.Fatalf("refused qualified later: %q", s)
	}

	// Program off: no code, no new referrals.
	if err := env.App.Store.SetSetting(ctx, referral.SettingEnabled, "0"); err != nil {
		t.Fatal(err)
	}
	off := signup(t, env, nil, "sixth", code, "")
	if s, _ := status(t, env, off); s != "" {
		t.Fatalf("recorded while off: %q", s)
	}
	var e apptest.APIError
	if st := a.Do(http.MethodPost, "/api/referral/code", nil, nil, &e); st != http.StatusForbidden || e.Error.Code != "referral_unavailable" {
		t.Fatalf("code while off: HTTP %d %+v", st, e)
	}
	var off2 referral.DTO
	a.Get("/api/referral", &off2)
	if off2.Available || off2.Reason != "disabled" {
		t.Fatalf("reason while off: %+v", off2)
	}
}

func TestAdmin(t *testing.T) {
	env := start(t)
	env.Admin("admin@uplance.test", pw)
	adm := env.Login("admin@uplance.test", pw)
	alice := env.User("alice@uplance.test", pw)
	a := env.Login("alice@uplance.test", pw)
	code := myCode(t, a).Code
	aliceBase := quota(t, env, alice)
	bob := signup(t, env, nil, "bob", code, "")
	age(t, env, bob, 20, true)
	evaluate(t, env)

	var u referral.AdminUserDTO
	if st := adm.Get(fmt.Sprintf("/api/admin/users/%d/referral", bob.ID), &u); st != http.StatusOK ||
		u.ReferredBy == nil || u.ReferredBy.ID != alice.ID || u.Status != referral.StatusQualified || u.ReceivedBytes != gib || u.BonusBytes != gib {
		t.Fatalf("bob's page: HTTP %d %+v", st, u)
	}
	if st := adm.Get(fmt.Sprintf("/api/admin/users/%d/referral", alice.ID), &u); st != http.StatusOK ||
		u.ReferredBy != nil || u.AsReferrer.Qualified != 1 || u.AsReferrer.EarnedBytes != gib || !u.HasCode {
		t.Fatalf("alice's page: HTTP %d %+v", st, u)
	}
	// Users see nothing of it.
	if st := a.Get(fmt.Sprintf("/api/admin/users/%d/referral", bob.ID), nil); st != http.StatusForbidden {
		t.Fatalf("user on the admin route: HTTP %d", st)
	}

	// Revoke bob's bonus by hand: both are taken back.
	if st := adm.Post(fmt.Sprintf("/api/admin/users/%d/referral/revoke", bob.ID), nil, &u); st != http.StatusOK ||
		u.Status != referral.StatusRevoked || u.Reason != referral.ReasonAdmin {
		t.Fatalf("revoke: HTTP %d %+v", st, u)
	}
	if quota(t, env, alice) != aliceBase {
		t.Fatalf("alice keeps the bonus: %d", quota(t, env, alice))
	}
	if st := adm.Post(fmt.Sprintf("/api/admin/users/%d/referral/revoke", bob.ID), nil, nil); st != http.StatusConflict {
		t.Fatalf("second revoke: HTTP %d", st)
	}

	// Blocking a referrer: bonus taken back, code gone, pending refused.
	carol := signup(t, env, nil, "carol", code, "")
	age(t, env, carol, 20, true)
	evaluate(t, env)
	dave := signup(t, env, nil, "dave", code, "")
	if quota(t, env, alice) != aliceBase+gib {
		t.Fatalf("before block: %d", quota(t, env, alice))
	}
	if st := adm.Put(fmt.Sprintf("/api/admin/users/%d/referral/blocked", alice.ID), map[string]any{"blocked": true}, &u); st != http.StatusOK ||
		!u.Blocked || u.HasCode || u.AsReferrer.EarnedBytes != 0 {
		t.Fatalf("block: HTTP %d %+v", st, u)
	}
	if quota(t, env, alice) != aliceBase {
		t.Fatalf("after block: %d", quota(t, env, alice))
	}
	if s, r := status(t, env, dave); s != referral.StatusRefused || r != referral.ReasonBlocked {
		t.Fatalf("dave: %q %q", s, r)
	}
	if s, _ := status(t, env, carol); s != referral.StatusQualified {
		t.Fatalf("carol keeps hers: %q", s)
	}
	var d referral.DTO
	if a.Get("/api/referral", &d); d.Available {
		t.Fatalf("blocked user may invite: %+v", d)
	}

	// Settings.
	var s referral.AdminDTO
	if st := adm.Get("/api/admin/referral", &s); st != http.StatusOK || !s.Enabled || s.ReferrerBytes != gib || s.QualifyDays != 14 {
		t.Fatalf("settings: HTTP %d %+v", st, s)
	}
	var e apptest.APIError
	if st := adm.Do(http.MethodPut, "/api/admin/referral", map[string]any{"qualifyDays": 0, "referrerBytes": -1}, nil, &e); st != http.StatusUnprocessableEntity ||
		e.Error.Fields["qualifyDays"] == "" || e.Error.Fields["referrerBytes"] == "" {
		t.Fatalf("invalid settings: HTTP %d %+v", st, e)
	}
	if st := adm.Put("/api/admin/referral", map[string]any{"enabled": false, "referredBytes": 2 * gib, "qualifyDays": 30}, &s); st != http.StatusOK ||
		s.Enabled || s.ReferredBytes != 2*gib || s.QualifyDays != 30 || s.ReferrerBytes != gib {
		t.Fatalf("saved settings: HTTP %d %+v", st, s)
	}
	if st := a.Put("/api/admin/referral", map[string]any{"enabled": true}, nil); st != http.StatusForbidden {
		t.Fatalf("user changes settings: HTTP %d", st)
	}
}
