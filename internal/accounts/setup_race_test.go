package accounts_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

// The setup link and a first password someone else sets never both win:
// whichever writes first keeps its credential, the other one is refused
// (ErrSetupDone; 409 for the link) and changes nothing. In order, both
// ways, then at the same time.
func TestSetupLinkVersusInitialPassword(t *testing.T) {
	env, _ := start(t)
	ctx := context.Background()
	kdf := json.RawMessage(env.App.Keys.KDF().String())
	useLink := func(token string, salt []byte) (int, apptest.APIError) {
		var e apptest.APIError
		code := env.Client().Do(http.MethodPost, "/api/auth/setup", map[string]any{"token": token,
			"authKey": deriveKeys(t, pw, salt, kdf).authKey, "salt": salt, "kdf": kdf}, nil, &e)
		return code, e
	}
	setupTokens := func(id int64) int {
		var n int
		env.App.Store.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM accounts_tokens WHERE user_id = ? AND kind = 'setup' AND used_at = 0`, id).Scan(&n)
		return n
	}

	// The link first: the first password is refused, the user's stays.
	u, token := pendingAccount(t, env, "link-first@uplance.test")
	salt := crypt.NewSalt()
	if code, e := useLink(token, salt); code != http.StatusOK {
		t.Fatalf("link: HTTP %d %+v", code, e)
	}
	if err := env.App.Keys.SetInitialByOther(ctx, u, "set by an administrator"); !errors.Is(err, store.ErrSetupDone) {
		t.Fatalf("first password after the link: %v", err)
	}
	if got, _ := env.App.Store.UserByID(ctx, u.ID); string(got.AuthSalt) != string(salt) || got.PasswordChangeRequired() {
		t.Fatalf("the user's password was overwritten: %+v", got)
	}
	signInV2(t, env, "link-first@uplance.test", pw)

	// The first password first: the link is revoked in the same write and refused.
	v, token2 := pendingAccount(t, env, "pw-first@uplance.test")
	if err := env.App.Keys.SetInitialByOther(ctx, v, "set by an administrator"); err != nil {
		t.Fatal(err)
	}
	if n := setupTokens(v.ID); n != 0 {
		t.Fatalf("%d setup links left after the first password", n)
	}
	if code, _ := useLink(token2, crypt.NewSalt()); code == http.StatusOK {
		t.Fatal("the link overwrote the first password")
	}
	if got, _ := env.App.Store.UserByID(ctx, v.ID); !got.PasswordChangeRequired() {
		t.Fatalf("first password lost: %+v", got)
	}

	// Both at once: exactly one wins, and the account holds the winner's credential.
	for i := 0; i < 4; i++ {
		w, tok := pendingAccount(t, env, "both"+string(rune('a'+i))+"@uplance.test")
		s := crypt.NewSalt()
		authKey := deriveKeys(t, pw, s, kdf).authKey
		var wg sync.WaitGroup
		var linkCode int
		var initErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			linkCode = env.Client().Do(http.MethodPost, "/api/auth/setup", map[string]any{"token": tok, "authKey": authKey, "salt": s, "kdf": kdf}, nil, nil)
		}()
		go func() { defer wg.Done(); initErr = env.App.Keys.SetInitialByOther(ctx, w, "set by an administrator") }()
		wg.Wait()
		got, _ := env.App.Store.UserByID(ctx, w.ID)
		linkWon, initWon := linkCode == http.StatusOK, initErr == nil
		if linkWon == initWon {
			t.Fatalf("round %d: link HTTP %d, first password %v: exactly one must win", i, linkCode, initErr)
		}
		if linkWon && (!errors.Is(initErr, store.ErrSetupDone) || string(got.AuthSalt) != string(s) || got.PasswordChangeRequired()) {
			t.Fatalf("round %d: link won, but %v %+v", i, initErr, got)
		}
		if initWon && (string(got.AuthSalt) == string(s) || !got.PasswordChangeRequired()) {
			t.Fatalf("round %d: first password won, but %+v", i, got)
		}
	}
}
