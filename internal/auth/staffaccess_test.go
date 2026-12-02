package auth

import (
	"context"
	"testing"

	"uplancemail/internal/store"
)

// StaffAccessSQL answers what AdminAccess answers, for every state of the
// setting and of the user's second factor.
func TestStaffAccessSQL(t *testing.T) {
	svc, st, alice := setup(t)
	ctx := context.Background()
	mk := func(email string) *store.User {
		u, err := st.CreateUser(ctx, store.CreateUserParams{Email: email, PasswordHash: "x", AllowV1: true})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	pending, confirmed := mk("pending@example.org"), mk("confirmed@example.org")
	err := st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO auth_totp (user_id, secret, confirmed_at, created_at) VALUES (?, 'S', 0, 1), (?, 'S', 5, 1)`,
			pending.ID, confirmed.ID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, setting := range []string{"", "0", "1", " 1\n"} {
		if setting != "" {
			if err := st.SetSetting(ctx, SettingRequireAdminMFA, setting); err != nil {
				t.Fatal(err)
			}
		}
		for _, u := range []*store.User{alice, pending, confirmed} {
			var got bool
			if err := st.Reader().QueryRowContext(ctx, `SELECT `+StaffAccessSQL+` FROM users u WHERE u.id = ?`, u.ID).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if want := svc.AdminAccess(ctx, u) == nil; got != want {
				t.Errorf("setting %q, %s: SQL %v, AdminAccess %v", setting, u.Email, got, want)
			}
		}
	}
}
