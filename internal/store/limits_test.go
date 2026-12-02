package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestMailboxLimit(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	err := f.s.Write(ctx, func(tx *Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM mailboxes WHERE user_id = ?`, f.user.ID).Scan(&n); err != nil {
			return err
		}
		for i := n; i < MaxMailboxes; i++ {
			if _, err := tx.CreateMailbox(ctx, f.user.ID, fmt.Sprintf("box%d", i), ""); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.s.CreateMailbox(ctx, f.user.ID, "one too many", "")
	if !errors.Is(err, ErrMailboxLimit) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("mailbox %d: %v, want ErrMailboxLimit", MaxMailboxes+1, err)
	}
}

func TestKeywordLimit(t *testing.T) {
	kws := make([]string, MaxKeywords+1)
	for i := range kws {
		kws[i] = fmt.Sprintf("k%d", i)
	}
	if _, err := NormalizeKeywords(kws[:MaxKeywords]); err != nil {
		t.Fatalf("%d keywords: %v", MaxKeywords, err)
	}
	if _, err := NormalizeKeywords(kws); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%d keywords: %v, want ErrInvalid", MaxKeywords+1, err)
	}
	// Adding to a full set fails too.
	if _, err := mergeKeywords(kws[:MaxKeywords], kws[MaxKeywords:], FlagsAdd); !errors.Is(err, ErrInvalid) {
		t.Fatalf("merge past the limit: %v, want ErrInvalid", err)
	}
}
