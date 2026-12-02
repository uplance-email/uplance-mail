package keyring

import (
	"context"
	"testing"

	"uplancemail/internal/store"
)

// Every reset by someone else leaves the account in "password change
// required" (docs/E2EE.md), whatever its keys: a keyed account, a keyless
// one, and one that is never keyed (exempt, it keeps a v1 hash). Long-lived
// protocol sessions see it as not active.
func TestResetByOtherRequiresPasswordChange(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"keyed", "keyless", "exempt"} {
		t.Run(kind, func(t *testing.T) {
			s, st, _ := setup(t)
			u := v2User(t, st, "rita@example.org", "pw 31 lang genug", s)
			switch kind {
			case "keyed":
				setupKey(t, s, st, u, "pw 31 lang genug")
			case "exempt":
				s.SetExempt(func(context.Context, *store.User) bool { return true })
			}
			if r := reload(t, st, u); r.PasswordChangeRequired() {
				t.Fatal("required before any reset")
			}
			if err := s.ResetByOther(ctx, reload(t, st, u), "pw 18 lang genug", ""); err != nil {
				t.Fatal(err)
			}
			r := reload(t, st, u)
			if !r.PasswordChangeRequired() {
				t.Fatal("a reset by someone else left the account unrestricted")
			}
			if _, active, err := st.AuthState(ctx, u.ID); err != nil || active {
				t.Fatalf("protocol sessions still active: %v %v", active, err)
			}
			refusedWhileRequired(t, s, u)
			ownPasswordSet(t, st, u)
			if r := reload(t, st, u); r.PasswordChangeRequired() {
				t.Fatal("still required after the user's own password")
			}
			if _, active, _ := st.AuthState(ctx, u.ID); !active {
				t.Fatal("not active after the user's own password")
			}
		})
	}
}
