package rules

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/aliases"
	"uplancemail/internal/store"
)

// Mail to "<alias>+tag@domain" reaches the alias owner (LookupAddress strips
// the +tag): it gets no vacation reply either, which would link the alias to
// the account (display name, account address, shared text). aliases.IsAlias
// once compared the raw local part and let the reply out.
func TestVacationSkipsTaggedHideMyEmailAlias(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	name := "Alice Example"
	if err := e.st.UpdateUser(ctx, e.alice.ID, store.UserUpdate{DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetVacation(ctx, &store.Vacation{UserID: e.alice.ID, Enabled: true, Subject: "Away", BodyText: "Back on Monday.", IntervalDays: 3}); err != nil {
		t.Fatal(err)
	}
	var a aliases.AliasDTO
	if st := e.Login("alice@example.test", "correct horse battery").Post("/api/aliases", map[string]any{"label": "shop"}, &a); st != http.StatusCreated {
		t.Fatalf("create alias: %d", st)
	}
	at := strings.LastIndexByte(a.Email, '@')
	tagged := a.Email[:at] + "+probe" + a.Email[at:]
	m := strings.Replace(msg("shop@remote.example", "order", ""), "To: alice@example.test", "To: "+tagged, 1)
	if err := e.SMTPSend("shop@remote.example", []string{tagged}, m); err != nil {
		t.Fatal(err)
	}
	if subs := e.out.take(); len(subs) != 0 {
		raw := subs[0].Raw
		t.Fatalf("auto-reply sent for tagged alias %s (names the account): has account addr=%v has name=%v\n%.600s",
			tagged, strings.Contains(raw, "alice@example.test"), strings.Contains(raw, "Alice"), raw)
	}
}

// One envelope to an alias and the account address files one copy: no
// vacation reply in either envelope order, also for a +tag form of the
// alias. A reply for one order and none for the other told the sender which
// account owns the alias.
func TestVacationRcptOrder(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	if err := e.st.SetVacation(ctx, &store.Vacation{UserID: e.alice.ID, Enabled: true, Subject: "Away", BodyText: "Back.", IntervalDays: 3}); err != nil {
		t.Fatal(err)
	}
	var a aliases.AliasDTO
	if st := e.Login("alice@example.test", "correct horse battery").Post("/api/aliases", map[string]any{"label": "shop"}, &a); st != http.StatusCreated {
		t.Fatalf("create alias: %d", st)
	}
	at := strings.LastIndexByte(a.Email, '@')
	tagged := a.Email[:at] + "+x" + a.Email[at:]
	for i, rc := range [][]string{
		{a.Email, "alice@example.test"},
		{"alice@example.test", a.Email},
		{"alice@example.test", tagged},
		{tagged, "alice@example.test"},
	} {
		from := "p" + string(rune('a'+i)) + "@remote.example"
		m := strings.Replace(msg(from, "probe", ""), "To: alice@example.test", "To: "+strings.Join(rc, ", "), 1)
		if err := e.SMTPSend(from, rc, m); err != nil {
			t.Fatal(err)
		}
		if n := len(e.out.take()); n != 0 {
			t.Fatalf("rcpts %v: %d vacation replies, want 0", rc, n)
		}
	}
	// The account address alone still gets its reply.
	if err := e.SMTPSend("pz@remote.example", []string{"alice@example.test"}, msg("pz@remote.example", "probe", "")); err != nil {
		t.Fatal(err)
	}
	if n := len(e.out.take()); n != 1 {
		t.Fatalf("account address alone: %d vacation replies, want 1", n)
	}
}
