package outbound

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// newAlias creates a hide-my-email alias for alice through the API.
func (h *harness) newAlias() string {
	h.t.Helper()
	c := h.env.Login("alice@example.test", pw)
	var al map[string]any
	var e apptest.APIError
	if code := c.Do("POST", "/api/aliases", map[string]any{"label": "shop"}, &al, &e); code/100 != 2 {
		h.t.Fatalf("create alias: %d %+v", code, e)
	}
	alias, _ := al["email"].(string)
	if alias == "" {
		h.t.Fatalf("no alias: %v", al)
	}
	return alias
}

func (h *harness) aliasSubmit(mailFrom, raw string, rcpts ...string) (submit.Receipt, error) {
	if len(rcpts) == 0 {
		rcpts = []string{"x@remote.test"}
	}
	return h.submit(submit.Submission{Kind: submit.KindUser, UserID: h.alice.ID, MailFrom: mailFrom, Rcpts: rcpts, Source: "test"}, raw)
}

func waitEvent(t *testing.T, sub *events.Subscription, typ events.Type) events.Event {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case ev := <-sub.C:
			if ev.Type == typ {
				return ev
			}
		case <-deadline:
			t.Fatalf("no %s event", typ)
		}
	}
}

// Spam blocks of mail from an alias block the alias, never the account, and
// nothing an administrator sees pairs the two (docs/ARCHITECTURE.md 5b).
func TestAliasSpamBlocksAliasNotAccount(t *testing.T) {
	h := setup(t, nil)
	root := h.env.Admin("root@example.test", pw)
	alias := h.newAlias()
	adminSub := h.env.App.Bus.Subscribe(root.ID, 64)
	defer adminSub.Close()
	ownerSub := h.env.App.Bus.Subscribe(h.alice.ID, 64)
	defer ownerSub.Close()

	for i := 0; i < 3; i++ {
		_, err := h.aliasSubmit(alias, rejectMsg(alias))
		var se *SpamError
		if !errors.As(err, &se) || se.Suspended {
			t.Fatalf("reject %d: %v", i, err)
		}
	}
	ev := waitEvent(t, adminSub, EventAliasBlocked)
	if _, ok := ev.Data.(map[string]any)["userId"]; ok || strings.Contains(fmt.Sprint(ev.Data), alias) {
		t.Errorf("admin event names the user or the alias: %+v", ev.Data)
	}
	if ev := waitEvent(t, ownerSub, EventAliasSendBlocked); ev.Data.(map[string]any)["alias"] != alias {
		t.Errorf("owner event: %+v", ev.Data)
	}

	// The alias may no longer send (403 / 554 5.7.1) ...
	_, err := h.aliasSubmit(alias, simpleMsg(alias, "x@remote.test", "hi"))
	var se *SpamError
	var he *httpapi.Error
	if !errors.As(err, &se) || !se.AliasBlocked || !errors.As(err, &he) || he.Status != 403 || he.Code != "alias_send_blocked" {
		t.Fatalf("blocked alias may still send: %v", err)
	}
	if e := submitErrorToSMTP(err).Error(); !strings.Contains(e, "554") && !strings.Contains(e, "5.7.1") {
		t.Errorf("SMTP mapping: %s", e)
	}
	// ... also with a +tag or from the account envelope with the alias in From.
	tagged := strings.Replace(alias, "@", "+x@", 1)
	if _, err := h.aliasSubmit(tagged, simpleMsg(tagged, "x@remote.test", "hi")); !errors.As(err, &se) || !se.AliasBlocked {
		t.Errorf("+tag of a blocked alias: %v", err)
	}
	if _, err := h.aliasSubmit("alice@example.test", simpleMsg(alias, "x@remote.test", "hi")); !errors.As(err, &se) || !se.AliasBlocked {
		t.Errorf("header From of a blocked alias: %v", err)
	}
	// ... but the account is not suspended, and the alias still receives.
	if _, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, simpleMsg("alice@example.test", "x@remote.test", "hi")); err != nil {
		t.Errorf("account suspended by alias blocks: %v", err)
	}
	if n := h.count(`SELECT count(*) FROM outbound_spam_suspensions`); n != 0 {
		t.Errorf("suspensions: %d", n)
	}
	if n := h.count(`SELECT count(*) FROM addresses WHERE enabled = 1 AND local_part || '@' || (SELECT name FROM domains WHERE id = domain_id) = ?`, alias); n != 1 {
		t.Errorf("blocked alias no longer receives: %d", n)
	}
	if n := h.count(`SELECT count(*) FROM aliases_strikes WHERE user_id = ?`, h.alice.ID); n != 1 {
		t.Errorf("strikes: %d", n)
	}

	// The owner's statement of reasons (internal/notices) goes to the alias
	// (hidden like any mail to one) and is in the app.
	waitFor(t, "notice delivered", func() bool {
		return h.count(`SELECT count(*) FROM outbound_rcpts r JOIN outbound_messages m ON m.id = r.message_id
			WHERE m.source = 'notice' AND r.rcpt = ? AND r.status = 'delivered'`, alias) == 1
	})
	if n := len(h.inbox(h.alice)); n != 1 {
		t.Errorf("owner's inbox: %d messages, want the notice", n)
	}
	if n := h.count(`SELECT count(*) FROM notices_items WHERE user_id = ? AND kind = 'alias_blocked' AND mail_to = ?
		AND body LIKE ? AND body LIKE '%Art. 17%' AND body LIKE '%#missbrauch%'`, h.alice.ID, alias, "%Alias "+alias+" gesperrt%"); n != 1 {
		t.Errorf("statement of reasons: %d", n)
	}
	if n := h.count(`SELECT count(*) FROM outbound_messages WHERE source = 'notice' AND hidden = 1`); n != 1 {
		t.Errorf("notice queue row not hidden: %d", n)
	}

	// Admin views: no user next to the alias's blocks, no suspension, and
	// no audit entry with the user id for any of it.
	admin := h.env.Login("root@example.test", pw)
	var log struct{ Items []SpamEntryDTO }
	if s := admin.Get("/api/admin/outbound/spam/log", &log); s != 200 || len(log.Items) != 3 {
		t.Fatalf("spam log: %d %+v", s, log)
	}
	for _, e := range log.Items {
		if e.UserID != 0 || e.Email != "" {
			t.Errorf("spam log names the owner: %+v", e)
		}
	}
	var mine struct{ Items []SpamEntryDTO }
	if admin.Get(fmt.Sprintf("/api/admin/outbound/spam/log?userId=%d", h.alice.ID), &mine); len(mine.Items) != 0 {
		t.Errorf("?userId= lists the alias's blocks: %+v", mine.Items)
	}
	var sus struct{ Items []SuspensionDTO }
	if admin.Get("/api/admin/outbound/spam/suspensions", &sus); len(sus.Items) != 0 {
		t.Errorf("suspensions: %+v", sus.Items)
	}
	var page struct{ Items []MessageDTO }
	admin.Get("/api/admin/outbound/queue", &page)
	for _, m := range page.Items {
		if m.Source == "notice" && (m.UserID != 0) {
			t.Errorf("queue shows the notice's owner: %+v", m)
		}
	}
	if n := h.count(`SELECT count(*) FROM audit_log WHERE user_id = ? AND action LIKE 'outbound.%'`, h.alice.ID); n != 0 {
		t.Errorf("audit entries with the owner: %d", n)
	}
	if n := h.count(`SELECT count(*) FROM audit_log WHERE action = 'outbound.alias_blocked' AND COALESCE(user_id, 0) = 0
		AND detail NOT LIKE ? AND detail NOT LIKE '%alice%'`, "%"+alias+"%"); n != 1 {
		t.Errorf("alias_blocked audit: %d", n)
	}
}

// Blocks of mail from the account address still suspend the account, and
// alias blocks do not add to them.
func TestAccountSpamStillSuspendsNotAlias(t *testing.T) {
	h := setup(t, nil)
	h.env.Admin("root@example.test", pw)
	alias := h.newAlias()
	for i := 0; i < 2; i++ {
		h.aliasSubmit(alias, rejectMsg(alias))
		h.userSubmit("alice@example.test", []string{"x@remote.test"}, rejectMsg("alice@example.test"))
	}
	if n := h.count(`SELECT count(*) FROM outbound_spam_suspensions`); n != 0 {
		t.Fatalf("2 account + 2 alias blocks suspended the account: %d", n)
	}
	if n := h.count(`SELECT count(*) FROM aliases_aliases WHERE send_blocked = 1`); n != 0 {
		t.Fatalf("alias blocked after 2 blocks: %d", n)
	}
	h.userSubmit("alice@example.test", []string{"x@remote.test"}, rejectMsg("alice@example.test"))
	if n := h.count(`SELECT count(*) FROM outbound_spam_suspensions WHERE user_id = ? AND cleared_at = 0`, h.alice.ID); n != 1 {
		t.Fatalf("third account block did not suspend: %d", n)
	}
	if n := h.count(`SELECT count(*) FROM aliases_aliases WHERE send_blocked = 1`); n != 0 {
		t.Errorf("account suspension blocked the alias flag: %d", n)
	}
}

// Bounces of mail from an alias block the alias, not the account.
func TestAliasBouncesBlockAlias(t *testing.T) {
	h := setup(t, nil, apptest.WithEnv("UPLANCEMAIL_OUTBOUND_BOUNCE_MIN", "2"), apptest.WithEnv("UPLANCEMAIL_OUTBOUND_HOLD_FLAGGED", "true"))
	h.env.Admin("root@example.test", pw)
	alias := h.newAlias()
	if _, err := h.aliasSubmit(alias, simpleMsg(alias, "x@remote.test", "list"), "perm1@remote.test", "perm2@remote.test", "ok@remote.test"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "alias blocked", func() bool { return h.count(`SELECT count(*) FROM aliases_aliases WHERE send_blocked = 1`) == 1 })
	if n := h.count(`SELECT count(*) FROM outbound_flags`); n != 0 {
		t.Errorf("account flagged for alias bounces: %d", n)
	}
	if n := h.count(`SELECT count(*) FROM audit_log WHERE user_id = ? AND action LIKE 'outbound.%'`, h.alice.ID); n != 0 {
		t.Errorf("audit entries with the owner: %d", n)
	}
	var se *SpamError
	if _, err := h.aliasSubmit(alias, simpleMsg(alias, "x@remote.test", "hi")); !errors.As(err, &se) || !se.AliasBlocked {
		t.Errorf("bounce-blocked alias may still send: %v", err)
	}
	if _, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, simpleMsg("alice@example.test", "x@remote.test", "hi")); err != nil {
		t.Errorf("account held for alias bounces: %v", err)
	}
	// The account's own bounces still flag the account.
	if _, err := h.userSubmit("alice@example.test", []string{"perm3@remote.test", "perm4@remote.test"},
		simpleMsg("alice@example.test", "x@remote.test", "list")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "account flag", func() bool {
		return h.count(`SELECT count(*) FROM outbound_flags WHERE user_id = ? AND cleared_at = 0`, h.alice.ID) == 1
	})
}

// Several aliases blocked within 30 days pause alias creation.
func TestAliasStrikesPauseCreation(t *testing.T) {
	h := setup(t, nil)
	h.spamSet(func(s *SpamSettings) { s.BlockLimit = 1 })
	for i := 0; i < 3; i++ {
		alias := h.newAlias()
		h.aliasSubmit(alias, rejectMsg(alias))
	}
	if n := h.count(`SELECT count(*) FROM aliases_aliases WHERE send_blocked = 1`); n != 3 {
		t.Fatalf("blocked aliases: %d", n)
	}
	if n := h.count(`SELECT count(*) FROM outbound_spam_suspensions`); n != 0 {
		t.Errorf("account suspended: %d", n)
	}
	c := h.env.Login("alice@example.test", pw)
	var e apptest.APIError
	if code := c.Do("POST", "/api/aliases", map[string]any{"label": "x"}, nil, &e); code != 403 || e.Error.Code != "alias_creation_suspended" {
		t.Errorf("creation after 3 strikes: %d %+v", code, e)
	}
	// Others are not affected.
	b := h.env.Login("bob@example.test", pw)
	if code := b.Do("POST", "/api/aliases", map[string]any{"label": "x"}, nil, &e); code != 201 {
		t.Errorf("bob: %d %+v", code, e)
	}
}

// L1: an alias in the header From moves the envelope sender to the alias, so
// the queue (and Return-Path) never pairs the account with it.
func TestAliasHeaderFromRewritesEnvelope(t *testing.T) {
	h := setup(t, nil)
	h.env.Admin("root@example.test", pw)
	alias := h.newAlias()
	rec, err := h.aliasSubmit("alice@example.test", simpleMsg(alias, "x@remote.test", "order"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := h.q.loadMessage(context.Background(), rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if m.MailFrom != alias || !m.Hidden {
		t.Errorf("envelope %q hidden %v, want the alias", m.MailFrom, m.Hidden)
	}
	waitFor(t, "remote delivery", func() bool { return len(h.mx.received()) == 1 })
	if got := h.mx.received()[0].from; got != alias {
		t.Errorf("remote MAIL FROM %q", got)
	}
	admin := h.env.Login("root@example.test", pw)
	var page struct{ Items []MessageDTO }
	admin.Get("/api/admin/outbound/queue", &page)
	for _, it := range page.Items {
		if it.ID == rec.ID && (it.UserID != 0 || it.MailFrom != alias || it.HeaderFrom != alias) {
			t.Errorf("queue row: %+v", it)
		}
	}
	// A header naming the alias next to another address is refused.
	mixed := strings.Replace(simpleMsg(alias, "x@remote.test", "x"), "<"+alias+">", "<"+alias+">, alice@example.test", 1)
	if _, err := h.aliasSubmit(alias, mixed); !errors.Is(err, submit.ErrSenderRefused) {
		t.Errorf("alias + account in From: %v", err)
	}
	// An alias envelope under the account's From becomes the account.
	rec2, err := h.aliasSubmit(alias, simpleMsg("alice@example.test", "x@remote.test", "y"))
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := h.q.loadMessage(context.Background(), rec2.ID); m == nil || m.MailFrom != "alice@example.test" || m.Hidden {
		t.Errorf("alias envelope under the account From: %+v", m)
	}
}

// A sender that is not sendable while Submit scans it (an alias switched
// off) but sendable again when the message is inserted (switched back on in
// between) must not be queued unscanned: preScan reports ran=false and the
// message is held for the background scan (verification v7).
func TestSenderToggledDuringScanIsHeldForScan(t *testing.T) {
	h := setup(t, nil)
	ctx := context.Background()
	c := h.env.Login("alice@example.test", pw)
	var al struct {
		ID    int64  `json:"id"`
		Email string `json:"email"`
	}
	var e apptest.APIError
	if code := c.Do("POST", "/api/aliases", map[string]any{"label": "race"}, &al, &e); code/100 != 2 || al.Email == "" {
		t.Fatalf("create alias: %d %+v", code, e)
	}
	toggle := func(on bool) {
		t.Helper()
		if code := c.Do("PATCH", fmt.Sprintf("/api/aliases/%d", al.ID), map[string]any{"enabled": on}, nil, &e); code/100 != 2 {
			t.Fatalf("toggle alias %v: %d %+v", on, code, e)
		}
	}

	sub := submit.Submission{Kind: submit.KindUser, UserID: h.alice.ID, MailFrom: al.Email, Rcpts: []string{"x@remote.test"}, Source: "test"}
	sub.Message = h.prepare(rejectMsg(al.Email))
	sub, err := h.q.alignEnvelope(ctx, sub)
	if err != nil {
		t.Fatal(err)
	}
	toggle(false)
	pre, ran, err := h.q.preScan(ctx, sub)
	if err != nil || pre != nil || ran {
		t.Fatalf("preScan with the alias off: pre=%v ran=%v err=%v", pre, ran, err)
	}
	toggle(true)
	var r submit.Receipt
	if err := h.st.Write(ctx, func(tx *store.Tx) error {
		var err error
		r, err = h.q.submitTx(ctx, tx, sub, pre, sub.Kind == submit.KindUser && ran)
		return err
	}); err != nil {
		t.Fatalf("submit after the alias came back: %v", err)
	}
	var hold string
	if err := h.st.Reader().QueryRow(`SELECT hold FROM outbound_messages WHERE id = ?`, r.ID).Scan(&hold); err != nil {
		t.Fatal(err)
	}
	if hold != "scan" {
		t.Fatalf("message queued with hold=%q, want it held for the background scan", hold)
	}
}
