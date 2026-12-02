package auth

import (
	"context"
	"testing"

	"uplancemail/internal/store"
)

// Setting the password and revoking the app passwords are one write: when
// the revocation fails, the password stays as it was (audit: the recovery
// reset revoked in a second transaction, so a failure there left a new
// password next to the app passwords made with the old one).
func TestPasswordAndRevocationAreOneWrite(t *testing.T) {
	svc, st, u := setup(t)
	ctx := context.Background()
	if _, _, err := svc.CreateAppPassword(ctx, u.ID, "phone"); err != nil {
		t.Fatal(err)
	}
	exec := func(q string) {
		t.Helper()
		if err := st.Write(ctx, func(tx *store.Tx) error { _, err := tx.ExecContext(ctx, q); return err }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TRIGGER test_no_revoke BEFORE DELETE ON app_passwords BEGIN SELECT RAISE(ABORT, 'revocation failed'); END`)
	before, err := st.UserByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func() error{
		"self-service change": func() error { return svc.SetPassword(ctx, u.ID, "another long password", "") },
		"recovery reset":      func() error { return svc.ResetPassword(ctx, u.ID, "recovered long password") },
		"v2 change": func() error {
			return svc.SetAuthV2(ctx, u.ID, make([]byte, 16), `{"alg":"argon2id","t":3,"m":65536,"p":1}`, make([]byte, 32), "")
		},
		"v2 recovery reset": func() error {
			return svc.ResetAuthV2(ctx, u.ID, make([]byte, 16), `{"alg":"argon2id","t":3,"m":65536,"p":1}`, make([]byte, 32))
		},
	} {
		if err := change(); err == nil {
			t.Fatalf("%s: no error although the revocation failed", name)
		}
		after, err := st.UserByID(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if after.PasswordHash != before.PasswordHash || after.AuthVersion != before.AuthVersion || after.AuthEpoch != before.AuthEpoch {
			t.Fatalf("%s: credential written without the revocation", name)
		}
	}
	exec(`DROP TRIGGER test_no_revoke`)
	if err := svc.ResetPassword(ctx, u.ID, "recovered long password"); err != nil {
		t.Fatal(err)
	}
	if aps, _ := st.ListAppPasswords(ctx, u.ID); len(aps) != 0 {
		t.Fatalf("%d app passwords after the reset", len(aps))
	}
}
