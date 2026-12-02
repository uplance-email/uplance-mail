package keylookup_test

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"uplancemail/internal/apptest"
	"uplancemail/internal/keylookup"
	"uplancemail/internal/wkd"
)

const pw = "correct horse battery staple"

func armoredKey(t *testing.T, email string) (string, []byte) {
	t.Helper()
	e, err := openpgp.NewEntity("", "", email, nil)
	if err != nil {
		t.Fatal(err)
	}
	var bin, arm bytes.Buffer
	_ = e.Serialize(&bin)
	w, _ := armor.Encode(&arm, openpgp.PublicKeyType, nil)
	_, _ = w.Write(bin.Bytes())
	_ = w.Close()
	return arm.String(), bin.Bytes()
}

type contacts struct {
	Items []keylookup.ContactKey `json:"items"`
}

func TestLookupOrderAndContacts(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	env.User("alice@example.test", pw)
	bob := env.User("bob@example.test", pw)
	alice := env.Login("alice@example.test", pw)
	env.Login("bob@example.test", pw) // makes bob's key
	ctx := context.Background()

	annaArmored, annaBin := armoredKey(t, "anna@remote.example")
	keylookup.FakeWKD(t, env.App, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/hu/"+wkd.Hash("anna")) {
			_, _ = w.Write(annaBin)
			return
		}
		http.NotFound(w, r)
	}, "openpgpkey.remote.example", "remote.example")

	look := func(email string) keylookup.Result {
		t.Helper()
		var res keylookup.Result
		if st := alice.Get("/api/keys/lookup?email="+email, &res); st != http.StatusOK {
			t.Fatalf("lookup %s: HTTP %d", email, st)
		}
		return res
	}

	// 1. Our own user.
	pk, err := env.App.Store.ActivePublicKey(ctx, bob.ID)
	if err != nil {
		t.Fatal(err)
	}
	res := look("bob@example.test")
	if !res.Found || !res.Usable || res.Source != keylookup.SourceUser || !strings.EqualFold(res.Fingerprint, pk.Fingerprint) ||
		!strings.Contains(res.PublicKey, "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatalf("own user: %+v", res)
	}
	// The WKD opt-out hides the key here too; a local domain is never asked over WKD.
	if err := wkd.SavePrefs(ctx, env.App.Store, bob.ID, wkd.Prefs{WKD: false, Autocrypt: true}); err != nil {
		t.Fatal(err)
	}
	if res := look("bob@example.test"); res.Found {
		t.Fatalf("opted-out user found: %+v", res)
	}

	// 3. A key alice imported for bob is the fallback.
	bobArmored, _ := armoredKey(t, "bob@example.test")
	var added contacts
	if st := alice.Post("/api/keys/contacts", map[string]string{"publicKey": bobArmored}, &added); st != http.StatusCreated || len(added.Items) != 1 {
		t.Fatalf("import: HTTP %d %+v", st, added)
	}
	if res := look("bob@example.test"); res.Source != keylookup.SourceContact || !res.Pinned || !res.Usable {
		t.Fatalf("contact key: %+v", res)
	}

	// 2. WKD of a remote domain, before contact keys; pinning marks it.
	res = look("anna@remote.example")
	if !res.Found || res.Source != keylookup.SourceWKD || !res.Usable || res.Pinned {
		t.Fatalf("wkd: %+v", res)
	}
	otherArmored, _ := armoredKey(t, "anna@remote.example")
	alice.Post("/api/keys/contacts", map[string]string{"publicKey": otherArmored}, nil)
	if res := look("anna@remote.example"); res.Source != keylookup.SourceWKD || res.Pinned {
		t.Fatalf("wkd before another contact key: %+v", res)
	}
	// Another key is stored for anna: pinning the WKD key asks first (409), then replaces it.
	var e0 apptest.APIError
	if st := alice.Do(http.MethodPost, "/api/keys/contacts", map[string]string{"publicKey": annaArmored, "email": "anna@remote.example", "source": "pinned"}, nil, &e0); st != http.StatusConflict ||
		e0.Error.Code != "key_exists" || e0.Error.Fields["anna@remote.example"] == "" {
		t.Fatalf("second key for anna: HTTP %d %+v", st, e0)
	}
	alice.Post("/api/keys/contacts", map[string]any{"publicKey": annaArmored, "email": "anna@remote.example", "source": "pinned", "replace": true}, nil)
	if res := look("anna@remote.example"); res.Source != keylookup.SourceContact || !res.Pinned || res.Mismatch != nil {
		t.Fatalf("pinned wkd key: %+v", res)
	}
	// 0. A pinned key wins over WKD; a different WKD key is named as a mismatch.
	pinnedOther, _ := armoredKey(t, "anna@remote.example")
	var pinnedRows contacts
	alice.Post("/api/keys/contacts", map[string]any{"publicKey": pinnedOther, "email": "anna@remote.example", "source": "pinned", "replace": true}, &pinnedRows)
	res = look("anna@remote.example")
	if res.Source != keylookup.SourceContact || !res.Pinned || len(pinnedRows.Items) != 1 ||
		!strings.EqualFold(res.Fingerprint, pinnedRows.Items[0].Fingerprint) ||
		res.Mismatch == nil || res.Mismatch.Source != keylookup.SourceWKD {
		t.Fatalf("pinned first: %+v", res)
	}
	// It also wins over our own user's key.
	if err := wkd.SavePrefs(ctx, env.App.Store, bob.ID, wkd.Prefs{WKD: true, Autocrypt: true}); err != nil {
		t.Fatal(err)
	}
	pinBob, _ := armoredKey(t, "bob@example.test")
	var pinBobRows contacts
	alice.Post("/api/keys/contacts", map[string]any{"publicKey": pinBob, "source": "pinned", "replace": true}, &pinBobRows)
	res = look("bob@example.test")
	if len(pinBobRows.Items) != 1 || !strings.EqualFold(res.Fingerprint, pinBobRows.Items[0].Fingerprint) || !res.Pinned ||
		res.Mismatch == nil || res.Mismatch.Source != keylookup.SourceUser || !strings.EqualFold(res.Mismatch.Fingerprint, pk.Fingerprint) {
		t.Fatalf("pinned before own user: %+v", res)
	}

	// Nobody has a key.
	if res := look("nobody@remote.example"); res.Found {
		t.Fatalf("unknown: %+v", res)
	}
	var e apptest.APIError
	if st := alice.Do(http.MethodGet, "/api/keys/lookup?email=not-an-address", nil, nil, &e); st != http.StatusUnprocessableEntity && st != http.StatusBadRequest {
		t.Fatalf("bad address: HTTP %d", st)
	}

	// Import refuses private keys and garbage.
	e2, _ := openpgp.NewEntity("", "", "x@remote.example", nil)
	var priv bytes.Buffer
	w, _ := armor.Encode(&priv, openpgp.PrivateKeyType, nil)
	_ = e2.SerializePrivate(w, nil)
	_ = w.Close()
	for _, k := range []string{priv.String(), "hello"} {
		if st := alice.Post("/api/keys/contacts", map[string]string{"publicKey": k}, nil); st < 400 {
			t.Fatalf("import of %.20q accepted", k)
		}
	}

	// Access control: anonymous, and another user's rows.
	if st := env.Client().Get("/api/keys/lookup?email=bob@example.test", nil); st != http.StatusUnauthorized {
		t.Fatalf("anonymous lookup: HTTP %d", st)
	}
	bobc := env.Login("bob@example.test", pw)
	var bobs contacts
	bobc.Get("/api/keys/contacts", &bobs)
	if len(bobs.Items) != 0 {
		t.Fatalf("bob sees alice's keys: %+v", bobs.Items)
	}
	var mine contacts
	alice.Get("/api/keys/contacts", &mine)
	if len(mine.Items) != 2 { // one key per address: bob, anna
		t.Fatalf("alice's keys: %d", len(mine.Items))
	}
	path := "/api/keys/contacts/" + itoa(mine.Items[0].ID)
	if st := bobc.Delete(path); st != http.StatusNotFound {
		t.Fatalf("bob deleted alice's key: HTTP %d", st)
	}
	if st := alice.Delete(path); st != http.StatusNoContent {
		t.Fatalf("delete: HTTP %d", st)
	}
}

func itoa(n int64) string {
	var b []byte
	for n > 0 || len(b) == 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// The WKD cache is per requesting user: a second user's lookup of the same
// address fetches again, so its timing tells nothing about the first one.
func TestWKDCachePerUser(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	env.User("alice@example.test", pw)
	env.User("bob@example.test", pw)
	alice := env.Login("alice@example.test", pw)
	bob := env.Login("bob@example.test", pw)
	_, annaBin := armoredKey(t, "anna@remote.example")
	var mu sync.Mutex
	fetches := 0
	keylookup.FakeWKD(t, env.App, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/hu/"+wkd.Hash("anna")) {
			mu.Lock()
			fetches++
			mu.Unlock()
			_, _ = w.Write(annaBin)
			return
		}
		http.NotFound(w, r)
	}, "openpgpkey.remote.example", "remote.example")
	count := func() int { mu.Lock(); defer mu.Unlock(); return fetches }
	var res keylookup.Result
	alice.Get("/api/keys/lookup?email=anna@remote.example", &res)
	if !res.Found || count() != 1 {
		t.Fatalf("alice: %+v, %d fetches", res, count())
	}
	alice.Get("/api/keys/lookup?email=anna@remote.example", &res)
	if count() != 1 {
		t.Fatalf("alice's second lookup not cached: %d fetches", count())
	}
	bob.Get("/api/keys/lookup?email=anna@remote.example", &res)
	if !res.Found || count() != 2 {
		t.Fatalf("bob shares alice's cache: %d fetches", count())
	}
}
