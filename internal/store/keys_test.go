package store

import (
	"context"
	"testing"
	"time"

	"uplancemail/internal/crypt"
)

// TestActivePublicKeyAcrossHandles: a second handle on the same database (as
// the "uplancemail user passwd" CLI is) makes a new key generation or
// retires the key; the first handle, which had the old key cached, must
// answer with the new state at once.
func TestActivePublicKeyAcrossHandles(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.giveKey()
	pk1, err := f.s.ActivePublicKey(ctx, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}

	other, err := Open(ctx, Options{Dir: f.dir})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	nk, err := crypt.GenerateKey(f.user.ID, 2, "Alice", f.user.Email, crypt.NewAK(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Write(ctx, func(tx *Tx) error {
		return tx.InsertUserKey(ctx, &UserKey{UserID: f.user.ID, Generation: 2, Fingerprint: nk.Fingerprint,
			Public: nk.Public, SealedPrivate: nk.SealedPrivate})
	}); err != nil {
		t.Fatal(err)
	}
	pk2, err := f.s.ActivePublicKey(ctx, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if pk2 == pk1 {
		t.Fatal("first handle still answers with the old generation's key")
	}
	again, err := f.s.ActivePublicKey(ctx, f.user.ID)
	if err != nil || again != pk2 {
		t.Fatalf("unchanged key should come from the cache: %v", err)
	}

	if err := other.Write(ctx, func(tx *Tx) error { return tx.RetireUserKey(ctx, f.user.ID) }); err != nil {
		t.Fatal(err)
	}
	if has, err := f.s.HasKey(ctx, f.user.ID); err != nil || has {
		t.Fatalf("after retire in another handle: has=%v err=%v", has, err)
	}
}
