package webmail_test

import (
	"context"
	"strings"
	"testing"

	"uplancemail/internal/store"
	"uplancemail/internal/webmail"
)

// Each identity hands compose its signature in both forms: rich HTML for the
// editor (sanitized again on the way out) and the text version that the
// plain-text side of a message uses.
func TestIdentitySignatures(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	st := f.env.App.Store
	work := &store.Signature{UserID: f.user.ID, Name: "Work", HTML: `<b>Alice</b><br><a href="https://uplance.cloud">uplance.cloud</a><script>x()</script>`, Text: "Alice\nuplance.cloud"}
	home := &store.Signature{UserID: f.user.ID, Name: "Home", HTML: "<i>A.</i>", Text: "A."}
	for _, s := range []*store.Signature{work, home} {
		if err := st.SaveSignature(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	list, err := st.ListIdentities(ctx, f.user.ID)
	if err != nil || len(list) == 0 {
		t.Fatalf("identities: %v", err)
	}
	list[0].SignatureID = work.ID
	if err := st.SaveIdentity(ctx, list[0]); err != nil {
		t.Fatal(err)
	}
	var ids struct{ Items []webmail.IdentityDTO }
	if st := f.c.Get("/api/send/identities", &ids); st != 200 || len(ids.Items) != 1 {
		t.Fatalf("identities: %d %+v", st, ids.Items)
	}
	got := ids.Items[0]
	if !strings.Contains(got.SignatureHTML, "<b>Alice</b>") || strings.Contains(got.SignatureHTML, "script") || got.SignatureText != "Alice\nuplance.cloud" {
		t.Errorf("signature: %+v", got)
	}

	// A message written with it keeps both versions where they belong.
	compose := map[string]any{"to": []map[string]string{{"email": "bob@remote.test"}}, "subject": "Signed",
		"html": `<p>Hi</p><div class="mc-sig"><br>-- <br>` + got.SignatureHTML + `</div>`,
		"text": "Hi\n\n-- \n" + got.SignatureText}
	var res webmail.SendResultDTO
	if st := f.c.Post("/api/send", compose, &res); st != 200 {
		t.Fatalf("send: %d", st)
	}
	raw := f.out.raw[0]
	if !strings.Contains(raw, "<b>Alice</b>") || !strings.Contains(raw, "--=20\r\nAlice\r\nuplance.cloud") { // "-- " in quoted-printable
		t.Errorf("sent message lacks the signature:\n%s", raw)
	}
}
