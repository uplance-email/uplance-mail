package aliases

import (
	"context"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/store"
)

func TestReservedAndGenerated(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
	s := &service{a: env.App, st: env.App.Store}
	if err := env.App.Store.AddReservedName(ctx, "river", "test"); err != nil {
		t.Fatal(err)
	}
	for local, want := range map[string]bool{
		"admin":            true,  // whole local part
		"admin.cove.1234":  true,  // one of its words
		"quiet.river.4821": true,  // a word reserved by the admin
		"quiet.brook.4821": false, // free
	} {
		if got, err := s.reserved(ctx, local); err != nil || got != want {
			t.Errorf("reserved(%q) = %v, %v; want %v", local, got, err, want)
		}
	}
	// Generated addresses are valid local parts and never reserved by default.
	for _, w := range append(adjectives[:], nouns[:]...) {
		if ok, _ := env.App.Store.IsReservedName(ctx, w); ok && w != "river" {
			t.Errorf("word %q is a reserved name", w)
		}
	}
	for range 200 {
		if l := generateLocal(); !store.ValidNewLocalPart(l) || strings.Contains(l, store.SubaddressSeparator) {
			t.Fatalf("invalid local part %q", l)
		}
	}
}
