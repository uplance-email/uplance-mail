package keylookup_test

import (
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
)

// The browser's signature over a pin (pre-audit M1): stored as given on the
// user's own row, answered with the list, the row pinned; anything that is
// not an armored signature, and another user's row, are refused.
func TestPinSignatureStored(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	env.User("alice@example.test", pw)
	env.User("bob@example.test", pw)
	alice := env.Login("alice@example.test", pw)
	bob := env.Login("bob@example.test", pw)

	armored, _ := armoredKey(t, "anna@remote.example")
	var added contacts
	if st := alice.Post("/api/keys/contacts", map[string]string{"publicKey": armored}, &added); st != http.StatusCreated || len(added.Items) != 1 {
		t.Fatalf("import: HTTP %d %+v", st, added)
	}
	row := added.Items[0]
	if row.PinSig != "" || row.Source != "imported" {
		t.Fatalf("a fresh import: %+v", row)
	}
	path := "/api/keys/contacts/" + itoa(row.ID) + "/pin"
	sig := "upin2:0123456789abcdef:" + strings.Repeat("A", 43) + "="
	// An OpenPGP signature (the first scheme, which a key the server can
	// hold could make) is no longer taken.
	old := "-----BEGIN PGP SIGNATURE-----\n\nwnUEARYKAB0WIQQ=\n=abcd\n-----END PGP SIGNATURE-----"
	if st := alice.Put(path, map[string]string{"pinSig": old}, nil); st != http.StatusUnprocessableEntity && st != http.StatusBadRequest {
		t.Fatalf("old pin signature: HTTP %d", st)
	}

	if st := alice.Put(path, map[string]string{"pinSig": "not a signature"}, nil); st != http.StatusUnprocessableEntity && st != http.StatusBadRequest {
		t.Fatalf("garbage pin signature: HTTP %d", st)
	}
	if st := bob.Put(path, map[string]string{"pinSig": sig}, nil); st != http.StatusNotFound {
		t.Fatalf("bob signed alice's pin: HTTP %d", st)
	}
	if st := alice.Put(path, map[string]string{"pinSig": sig}, nil); st != http.StatusNoContent {
		t.Fatalf("pin signature: HTTP %d", st)
	}
	var list contacts
	alice.Get("/api/keys/contacts", &list)
	if len(list.Items) != 1 || list.Items[0].PinSig != sig || list.Items[0].Source != "pinned" {
		t.Fatalf("after the pin: %+v", list.Items)
	}
	// Importing the same key again keeps the signature (same address and fingerprint).
	alice.Post("/api/keys/contacts", map[string]string{"publicKey": armored}, nil)
	alice.Get("/api/keys/contacts", &list)
	if len(list.Items) != 1 || list.Items[0].PinSig != sig {
		t.Fatalf("re-import dropped the pin signature: %+v", list.Items)
	}
}
