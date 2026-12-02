package accounts_test

import (
	"bytes"
	"context"
	"crypto"
	"encoding/hex"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"uplancemail/internal/accounts"
	"uplancemail/internal/aliases"
	"uplancemail/internal/apptest"
	"uplancemail/internal/crypt"
	"uplancemail/internal/paired"
	"uplancemail/internal/store"
	"uplancemail/internal/wkd"
)

// putActiveKey makes e the user's active key (the next generation).
func putActiveKey(t *testing.T, st *store.Store, userID int64, e *openpgp.Entity) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := e.Serialize(&b); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	err := st.Write(ctx, func(tx *store.Tx) error {
		g, err := tx.MaxKeyGeneration(ctx, userID)
		if err != nil {
			return err
		}
		return tx.InsertUserKey(ctx, &store.UserKey{UserID: userID, Generation: g + 1,
			Fingerprint: strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint)), Public: b.Bytes(), SealedPrivate: []byte{1}})
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// addUID adds the user ID "<email>" to e as the browser does: a fresh
// self-certification with the primary user's key properties and no
// primary-user-ID flag (certPackets).
func addUID(t *testing.T, e *openpgp.Entity, email string) {
	t.Helper()
	id := "<" + email + ">"
	_, raw := certPackets(t, e, id)
	p, err := packet.Read(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	sig := p.(*packet.Signature)
	e.Identities[id] = &openpgp.Identity{Name: id, UserId: &packet.UserId{Id: id, Email: email}, SelfSignature: sig, Signatures: []*packet.Signature{sig}}
}

func pub(t *testing.T, e *openpgp.Entity) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := e.Serialize(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func wkdGet(t *testing.T, env *apptest.Env, domain, local string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, env.URL+"/.well-known/openpgpkey/"+domain+"/hu/"+wkd.Hash(local)+"?l="+local, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "openpgpkey." + domain
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

// User IDs for the paired address (GET /api/keys/user-ids, PUT /api/keys/public).
func TestKeyUserIDs(t *testing.T) {
	env, _ := start(t, apptest.WithEnv(paired.Env, "uplance.test:new.test"))
	env.Domain("new.test")
	ctx := context.Background()
	st := env.App.Store
	anna := env.User("anna@uplance.test", pw) // gets anna@new.test too (paired)
	env.User("bob@uplance.test", pw)
	c := env.Login("anna@uplance.test", pw)

	// A hide-my-email alias: an address of the account, and an identity,
	// that must never be tied to the key.
	var alias aliases.AliasDTO
	var ae apptest.APIError
	if code := c.Do(http.MethodPost, "/api/aliases", map[string]any{"label": "shop"}, &alias, &ae); code != http.StatusCreated {
		t.Fatalf("alias: %d %+v", code, ae)
	}

	// A verified domain of her own with an identity and a second mailbox
	// address: hers, but never linked to the key (only the paired partner is).
	own, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "anna.example", Kind: store.DomainUser, OwnerUserID: anna.ID, Verified: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveIdentity(ctx, &store.Identity{UserID: anna.ID, Email: "work@anna.example"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.CanSendAs(ctx, anna.ID, "work@anna.example"); err != nil || !ok {
		t.Fatalf("CanSendAs work@anna.example: %v %v", ok, err)
	}
	// (A second mailbox row on the same account, as the store makes them
	// for paired domains; there is no API for it, so written directly.)
	if err := st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO addresses (domain_id, local_part, kind, user_id, created_at) VALUES (?, 'box', 'mailbox', ?, ?)`,
			own.ID, anna.ID, tx.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if boxes, _ := st.MailboxAddresses(ctx, anna.ID); !slices.Contains(boxes, "box@anna.example") {
		t.Fatalf("mailbox addresses: %v", boxes)
	}

	e, err := openpgp.NewEntity("", "", "anna@uplance.test", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA,
		Time: func() time.Time { return time.Now().Add(-time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	stored := putActiveKey(t, st, anna.ID, e)
	fp := strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint))
	if _, err := st.ActivePublicKey(ctx, anna.ID); err != nil { // warm the cache
		t.Fatal(err)
	}

	var dto accounts.KeyUserIDsDTO
	if code := c.Get("/api/keys/user-ids", &dto); code != http.StatusOK {
		t.Fatalf("GET user-ids: %d", code)
	}
	if !dto.HasKey || dto.Fingerprint != fp || !bytes.Equal(dto.PublicKey, stored) ||
		!slices.Equal(dto.UserIDs, []string{"anna@uplance.test"}) || !slices.Equal(dto.Addresses, []string{"anna@uplance.test", "anna@new.test"}) {
		t.Fatalf("GET user-ids: %+v", dto)
	}
	if slices.Contains(dto.Addresses, strings.ToLower(alias.Email)) {
		t.Fatal("the alias is offered as a user ID")
	}
	// Before: WKD has anna@uplance.test only.
	if code, _ := wkdGet(t, env, "new.test", "anna"); code != http.StatusNotFound {
		t.Fatalf("WKD anna@new.test before: %d", code)
	}

	put := func(body any) (int, apptest.APIError, accounts.KeyUserIDsDTO) {
		var out accounts.KeyUserIDsDTO
		var e apptest.APIError
		code := c.Do(http.MethodPut, "/api/keys/public", body, &out, &e)
		return code, e, out
	}
	refused := func(name string, key []byte, fingerprint string, wantCode int) {
		t.Helper()
		code, e, _ := put(map[string]any{"fingerprint": fingerprint, "publicKey": key})
		if code != wantCode {
			t.Fatalf("%s: HTTP %d %+v, want %d", name, code, e, wantCode)
		}
		if got, _ := st.ActivePublicKey(ctx, anna.ID); !bytes.Equal(got.Binary(), stored) {
			t.Fatalf("%s: the stored key changed", name)
		}
	}

	// Refusals: another account's address, the alias, a foreign primary
	// key, secret key material, a stale fingerprint.
	foreign := newEntityLike(t, e)
	addUID(t, foreign, "bob@uplance.test")
	refused("foreign address", pub(t, foreign), fp, http.StatusUnprocessableEntity)
	hidden := newEntityLike(t, e)
	addUID(t, hidden, strings.ToLower(alias.Email))
	refused("alias", pub(t, hidden), fp, http.StatusUnprocessableEntity)
	identity := newEntityLike(t, e)
	addUID(t, identity, "work@anna.example")
	refused("identity on her own domain", pub(t, identity), fp, http.StatusUnprocessableEntity)
	secondBox := newEntityLike(t, e)
	addUID(t, secondBox, "box@anna.example")
	refused("second mailbox address", pub(t, secondBox), fp, http.StatusUnprocessableEntity)
	both := newEntityLike(t, e)
	addUID(t, both, "anna@new.test")
	addUID(t, both, "work@anna.example")
	refused("partner plus identity", pub(t, both), fp, http.StatusUnprocessableEntity)
	other, _ := openpgp.NewEntity("", "", "anna@uplance.test", nil)
	addUID(t, other, "anna@new.test")
	refused("wrong primary", pub(t, other), fp, http.StatusUnprocessableEntity)
	var sec bytes.Buffer
	if err := e.SerializePrivate(&sec, nil); err != nil {
		t.Fatal(err)
	}
	refused("secret key", sec.Bytes(), fp, http.StatusUnprocessableEntity)
	refused("oversized", bytes.Repeat([]byte{0xcd, 0x05, '<', 'a', '@', 'b', '>'}, crypt.MaxAccountKeyBytes/7+1), fp, http.StatusUnprocessableEntity)
	refused("other fingerprint", pub(t, other), strings.ToUpper(hex.EncodeToString(other.PrimaryKey.Fingerprint)), http.StatusConflict)

	// The real thing: anna@new.test added.
	good := newEntityLike(t, e)
	addUID(t, good, "anna@new.test")
	code, perr, out := put(map[string]any{"fingerprint": fp, "publicKey": pub(t, good)})
	if code != http.StatusOK || !slices.Equal(out.UserIDs, []string{"anna@uplance.test", "anna@new.test"}) || out.Fingerprint != fp {
		t.Fatalf("PUT: %d %+v %+v", code, perr, out)
	}
	pk, err := st.ActivePublicKey(ctx, anna.ID) // the cache was dropped
	if err != nil || pk.Fingerprint != fp {
		t.Fatal(err)
	}
	if emails, _ := crypt.KeyUIDEmails(pk.Binary()); len(emails) != 2 {
		t.Fatalf("stored user IDs: %v", emails)
	}
	after := pk.Binary()

	// Idempotent: the same upload again changes nothing.
	if code, perr, out := put(map[string]any{"fingerprint": fp, "publicKey": pub(t, good)}); code != http.StatusOK || len(out.UserIDs) != 2 {
		t.Fatalf("PUT again: %d %+v", code, perr)
	}
	if pk, _ := st.ActivePublicKey(ctx, anna.ID); !bytes.Equal(pk.Binary(), after) {
		t.Fatal("a repeated upload changed the key")
	}

	// WKD serves the key under both domains, each with its own user ID only.
	for _, d := range []string{"uplance.test", "new.test"} {
		code, body := wkdGet(t, env, d, "anna")
		if code != http.StatusOK {
			t.Fatalf("WKD anna@%s: %d", d, code)
		}
		k, err := openpgp.ReadEntity(packet.NewReader(bytes.NewReader(body)))
		if err != nil || len(k.Identities) != 1 || k.Identities["<anna@"+d+">"] == nil ||
			!bytes.Equal(k.PrimaryKey.Fingerprint, e.PrimaryKey.Fingerprint) {
			t.Fatalf("WKD anna@%s: %v %+v", d, err, k)
		}
	}
	// The alias never: no user ID, so no key.
	aliasLocal, aliasDomain, _ := strings.Cut(strings.ToLower(alias.Email), "@")
	if code, _ := wkdGet(t, env, aliasDomain, aliasLocal); code != http.StatusNotFound {
		t.Fatalf("WKD alias: %d", code)
	}
	// Autocrypt for mail from the new address.
	if h, err := wkd.AutocryptHeader(ctx, st, anna.ID, "anna@new.test"); err != nil || !strings.Contains(h, "addr=anna@new.test;") {
		t.Fatalf("Autocrypt: %q %v", h, err)
	}
	if h, _ := wkd.AutocryptHeader(ctx, st, anna.ID, alias.Email); h != "" {
		t.Fatal("Autocrypt for the alias")
	}

	// Rate limit: the per-account bucket runs out.
	for i := 0; i < 30; i++ {
		code, _, _ := put(map[string]any{"fingerprint": fp, "publicKey": pub(t, good)})
		if code == http.StatusTooManyRequests {
			return
		}
	}
	t.Fatal("never rate-limited")
}

// newEntityLike is e (its private key too) as a separate value, so user IDs
// added to it do not show up on e.
func newEntityLike(t *testing.T, e *openpgp.Entity) *openpgp.Entity {
	t.Helper()
	var b bytes.Buffer
	if err := e.SerializePrivateWithoutSigning(&b, nil); err != nil {
		t.Fatal(err)
	}
	c, err := openpgp.ReadEntity(packet.NewReader(&b))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// newBody strips a new-format packet header (go-crypto writes those).
func newBody(t *testing.T, raw []byte) []byte {
	t.Helper()
	if raw[0]&0xc0 != 0xc0 {
		t.Fatal("not a new-format packet")
	}
	switch l := raw[1]; {
	case l < 192:
		return raw[2:]
	case l < 224:
		return raw[3:]
	case l == 255:
		return raw[6:]
	}
	t.Fatal("partial length")
	return nil
}

// certPackets returns a user ID packet for id and a self-certification by
// e's primary key with its primary user's key properties.
func certPackets(t *testing.T, e *openpgp.Entity, id string) (uid, sig []byte) {
	t.Helper()
	keyID := e.PrimaryKey.KeyId
	ref := e.PrimaryIdentity().SelfSignature
	s := &packet.Signature{Version: 4, SigType: packet.SigTypePositiveCert, PubKeyAlgo: e.PrimaryKey.PubKeyAlgo,
		Hash: crypto.SHA256, CreationTime: time.Now().Add(-time.Minute), IssuerKeyId: &keyID,
		IssuerFingerprint: e.PrimaryKey.Fingerprint, FlagsValid: ref.FlagsValid, FlagSign: ref.FlagSign,
		FlagCertify: ref.FlagCertify, KeyLifetimeSecs: ref.KeyLifetimeSecs, SEIPDv1: ref.SEIPDv1, SEIPDv2: ref.SEIPDv2,
		PreferredSymmetric: ref.PreferredSymmetric, PreferredHash: ref.PreferredHash, PreferredCompression: ref.PreferredCompression}
	if err := s.SignUserId(id, e.PrimaryKey, e.PrivateKey, nil); err != nil {
		t.Fatal(err)
	}
	var u, b bytes.Buffer
	(&packet.UserId{Id: id}).Serialize(&u)
	s.Serialize(&b)
	return u.Bytes(), b.Bytes()
}

// Security review: user IDs for an alias, another account and an external
// address hidden in the slack of the partner's self-certification (after
// the signature's MPIs, inside the same packet). Before the fix they were
// stored and WKD and Autocrypt served the key for the alias.
func TestKeyUserIDsSmuggledPackets(t *testing.T) {
	env, _ := start(t, apptest.WithEnv(paired.Env, "uplance.test:new.test"))
	env.Domain("new.test")
	ctx := context.Background()
	st := env.App.Store
	anna := env.User("anna@uplance.test", pw)
	env.User("bob@uplance.test", pw)
	c := env.Login("anna@uplance.test", pw)
	var alias aliases.AliasDTO
	var ae apptest.APIError
	if code := c.Do(http.MethodPost, "/api/aliases", map[string]any{"label": "shop"}, &alias, &ae); code != http.StatusCreated {
		t.Fatalf("alias: %d %+v", code, ae)
	}
	aliasAddr := strings.ToLower(alias.Email)

	e, err := openpgp.NewEntity("", "", "anna@uplance.test", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA,
		Time: func() time.Time { return time.Now().Add(-time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	stored := putActiveKey(t, st, anna.ID, e)
	fp := strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint))

	uid, sig := certPackets(t, e, "<anna@new.test>")
	var hidden []byte
	for _, id := range []string{"<" + aliasAddr + ">", "<bob@uplance.test>", "<ceo@bank.example>"} {
		u, s := certPackets(t, e, id)
		hidden = append(append(hidden, u...), s...)
	}
	for i := range 20 { // past the user-ID limit
		u, s := certPackets(t, e, "<x"+string(rune('a'+i))+"@cap.example>")
		hidden = append(append(hidden, u...), s...)
	}
	body := append(append([]byte{}, newBody(t, sig)...), hidden...)
	n := len(body)
	smuggled := append([]byte{0xc2, 0xff, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}, body...)

	// The upload: the stored key with uid + smuggled before the subkey.
	full := pub(t, e)
	var up bytes.Buffer
	for b, inserted := full, false; len(b) > 0; {
		var hdr, l int
		switch l0 := int(b[1]); {
		case l0 < 192:
			hdr, l = 2, l0
		case l0 < 224:
			hdr, l = 3, (l0-192)<<8+int(b[2])+192
		default:
			hdr, l = 6, int(b[2])<<24|int(b[3])<<16|int(b[4])<<8|int(b[5])
		}
		if b[0]&0x3f == 14 && !inserted {
			up.Write(uid)
			up.Write(smuggled)
			inserted = true
		}
		up.Write(b[:hdr+l])
		b = b[hdr+l:]
	}
	if up.Len() > crypt.MaxAccountKeyBytes {
		t.Fatalf("upload %d bytes", up.Len())
	}

	var perr apptest.APIError
	if code := c.Do(http.MethodPut, "/api/keys/public", map[string]any{"fingerprint": fp, "publicKey": up.Bytes()}, nil, &perr); code != http.StatusUnprocessableEntity {
		t.Fatalf("smuggled upload: HTTP %d %+v, want 422", code, perr)
	}
	if pk, _ := st.ActivePublicKey(ctx, anna.ID); !bytes.Equal(pk.Binary(), stored) {
		t.Fatal("the stored key changed")
	}
	aliasLocal, aliasDomain, _ := strings.Cut(aliasAddr, "@")
	if code, _ := wkdGet(t, env, aliasDomain, aliasLocal); code != http.StatusNotFound {
		t.Fatalf("WKD for the alias: %d", code)
	}
	if h, _ := wkd.AutocryptHeader(ctx, st, anna.ID, aliasAddr); h != "" {
		t.Fatal("Autocrypt header for the alias")
	}
	// The same partner user ID without the hidden packets goes through.
	var clean bytes.Buffer
	clean.Write(bytes.Replace(up.Bytes(), smuggled, sig, 1))
	var out accounts.KeyUserIDsDTO
	if code := c.Do(http.MethodPut, "/api/keys/public", map[string]any{"fingerprint": fp, "publicKey": clean.Bytes()}, &out, &perr); code != http.StatusOK ||
		!slices.Equal(out.UserIDs, []string{"anna@uplance.test", "anna@new.test"}) {
		t.Fatalf("clean upload: %d %+v %v", code, perr, out.UserIDs)
	}
}
