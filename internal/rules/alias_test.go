package rules

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/aliases"
	"uplancemail/internal/store"
)

// Mail to a hide-my-email alias gets no auto-reply: the same text and the
// account's name from several aliases would tie them together (and the
// reply confirms that the alias is read). docs/ARCHITECTURE.md 5b.
func TestVacationNotForHideMyEmailAlias(t *testing.T) {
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
	m := strings.Replace(msg("shop@remote.example", "order", ""), "To: alice@example.test", "To: "+a.Email, 1)
	if err := e.SMTPSend("shop@remote.example", []string{a.Email}, m); err != nil {
		t.Fatal(err)
	}
	if subs := e.out.take(); len(subs) != 0 {
		t.Fatalf("auto-reply to alias mail: %+v", subs)
	}
	// The account address still gets one, from that address.
	if err := e.SMTPSend("bob@remote.example", to, msg("bob@remote.example", "hello", "")); err != nil {
		t.Fatal(err)
	}
	if subs := e.out.take(); len(subs) != 1 || !strings.Contains(subs[0].Raw, "alice@example.test") {
		t.Fatalf("account address reply: %+v", subs)
	}
}
