package wkd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"uplancemail/internal/apptest"
	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
	"uplancemail/internal/tlsprov"
)

func TestHash(t *testing.T) {
	// The example of draft-koch-openpgp-webkey-service, section 3.1.
	if got := Hash("Joe.Doe"); got != "iy9q119eutrkn8s1mk4r39qejnbu3n5q" {
		t.Fatalf("Hash = %s", got)
	}
}

func giveKey(t *testing.T, st *store.Store, u *store.User) {
	t.Helper()
	k, err := crypt.GenerateKey(u.ID, 1, "", u.Email, crypt.NewAK(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	err = st.Write(context.Background(), func(tx *store.Tx) error {
		return tx.InsertUserKey(context.Background(), &store.UserKey{UserID: u.ID, Generation: 1, Fingerprint: k.Fingerprint,
			Public: k.Public, SealedPrivate: k.SealedPrivate})
	})
	if err != nil {
		t.Fatal(err)
	}
}

// MinimalKey keeps only the asked user ID.
func TestMinimalKey(t *testing.T) {
	e, err := openpgp.NewEntity("", "", "one@example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.AddUserId("", "", "two@example.test", nil); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := e.Serialize(&b); err != nil {
		t.Fatal(err)
	}
	min, err := MinimalKey(b.Bytes(), "TWO@example.test")
	if err != nil {
		t.Fatal(err)
	}
	m, err := openpgp.ReadEntity(packet.NewReader(bytes.NewReader(min)))
	if err != nil || len(m.Identities) != 1 || m.Identities["<two@example.test>"] == nil || len(m.Subkeys) != 1 {
		t.Fatalf("minimal: %v %+v", err, m)
	}
	if _, err := MinimalKey(b.Bytes(), "three@example.test"); err != ErrNoUID {
		t.Fatalf("missing uid: %v", err)
	}
}

func get(t *testing.T, env *apptest.Env, host, path string) (int, []byte, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, env.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, resp.Header
}

func TestDirectory(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
	env.Domain("example.test")
	carol := env.User("carol@example.test", "correct horse battery")
	env.User("bob@example.test", "correct horse battery") // no key
	giveKey(t, env.App.Store, carol)
	hash := Hash("carol")
	adv := "/.well-known/openpgpkey/example.test/hu/" + hash

	for _, path := range []string{adv + "?l=carol", adv, adv + "?l=Carol"} {
		code, body, h := get(t, env, "openpgpkey.example.test", path)
		if code != http.StatusOK || h.Get("Content-Type") != "application/octet-stream" {
			t.Fatalf("%s: HTTP %d %s", path, code, h.Get("Content-Type"))
		}
		e, err := openpgp.ReadEntity(packet.NewReader(bytes.NewReader(body)))
		if err != nil || len(e.Identities) != 1 {
			t.Fatalf("%s: key %v", path, err)
		}
		for name := range e.Identities {
			if name != "<carol@example.test>" {
				t.Fatalf("uid %q", name)
			}
		}
	}
	// The direct method on the domain itself.
	if code, _, _ := get(t, env, "example.test", "/.well-known/openpgpkey/hu/"+hash+"?l=carol"); code != http.StatusOK {
		t.Fatalf("direct: %d", code)
	}
	// Policy files.
	for host, path := range map[string]string{"openpgpkey.example.test": "/.well-known/openpgpkey/example.test/policy",
		"example.test": "/.well-known/openpgpkey/policy"} {
		if code, body, _ := get(t, env, host, path); code != http.StatusOK || len(body) != 0 {
			t.Fatalf("policy %s: %d %q", path, code, body)
		}
	}
	// Misses are all 404.
	for _, c := range []struct{ host, path string }{
		{"openpgpkey.other.test", adv},                                                        // wrong host
		{"openpgpkey.example.test", adv + "?l=bob"},                                           // l does not match the hash
		{"openpgpkey.example.test", "/.well-known/openpgpkey/example.test/hu/" + Hash("bob")}, // no key
		{"openpgpkey.example.test", "/.well-known/openpgpkey/example.test/hu/" + Hash("nobody")},
		{"openpgpkey.unknown.test", "/.well-known/openpgpkey/unknown.test/hu/" + hash}, // not a local domain
		{"unknown.test", "/.well-known/openpgpkey/hu/" + hash},
		{"openpgpkey.example.test", "/.well-known/openpgpkey/example.test/hu/short"},
	} {
		if code, _, _ := get(t, env, c.host, c.path); code != http.StatusNotFound {
			t.Errorf("%s %s: HTTP %d, want 404", c.host, c.path, code)
		}
	}
	// Opt-out.
	if err := SavePrefs(ctx, env.App.Store, carol.ID, Prefs{WKD: false, Autocrypt: true}); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := get(t, env, "openpgpkey.example.test", adv+"?l=carol"); code != http.StatusNotFound {
		t.Fatalf("opted out: HTTP %d", code)
	}
}

func TestPrefsAPI(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	env.User("dave@example.test", "correct horse battery")
	c := env.Login("dave@example.test", "correct horse battery")
	var p prefsDTO
	if code := c.Get("/api/account/key-publishing", &p); code != http.StatusOK || !p.WKD || !p.Autocrypt {
		t.Fatalf("defaults: %d %+v", code, p)
	}
	if code := c.Put("/api/account/key-publishing", map[string]bool{"wkd": false}, &p); code != http.StatusOK || p.WKD || !p.Autocrypt {
		t.Fatalf("put: %d %+v", code, p)
	}
	if code := c.Put("/api/account/key-publishing", map[string]bool{"autocrypt": false}, &p); code != http.StatusOK || p.WKD || p.Autocrypt {
		t.Fatalf("put 2: %d %+v", code, p)
	}
	if code := env.Client().Get("/api/account/key-publishing", &p); code != http.StatusUnauthorized {
		t.Fatalf("signed out: %d", code)
	}
}

func TestAutocryptHeaderFolding(t *testing.T) {
	h := FormatAutocrypt("a@b.test", bytes.Repeat([]byte{0xff}, 300))
	lines := bytes.Split([]byte(h), []byte("\r\n"))
	if string(lines[0]) != "Autocrypt: addr=a@b.test; prefer-encrypt=mutual; keydata=" {
		t.Fatalf("first line %q", lines[0])
	}
	for _, l := range lines[1 : len(lines)-1] {
		if len(l) > 78 || l[0] != ' ' {
			t.Fatalf("bad line %q", l)
		}
	}
	if len(lines[len(lines)-1]) != 0 {
		t.Fatal("no final CRLF")
	}
}

type fakeNames struct{ refreshed atomic.Int32 }

func (f *fakeNames) AddNames(tlsprov.NameSource)               {}
func (f *fakeNames) AddPendingNames(tlsprov.NameSource) func() { return func() {} }
func (f *fakeNames) Refresh()                                  { f.refreshed.Add(1) }

func TestCertNames(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	env.Domain("away.test")
	if _, err := env.App.Store.CreateDomain(context.Background(), store.CreateDomainParams{Name: "unverified.test", Kind: store.DomainPlatform}); err != nil {
		t.Fatal(err)
	}
	f := &fakeNames{}
	s := newService(env.App)
	s.certNames = f
	s.cname = func(_ context.Context, host string) (string, error) { return host, nil }
	s.localAddrs = func() []netip.Addr { return nil }
	ip := func(v string) []net.IPAddr { return []net.IPAddr{{IP: net.ParseIP(v)}} }
	s.lookup = func(_ context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case s.ownHosts[0], "openpgpkey.example.test", "openpgpkey.unverified.test":
			return ip("192.0.2.10"), nil
		case "openpgpkey.away.test":
			return ip("192.0.2.99"), nil
		}
		return nil, &net.DNSError{IsNotFound: true}
	}
	s.checkNames(context.Background())
	if got := s.certHosts(context.Background()); len(got) != 1 || got[0] != "openpgpkey.example.test" || f.refreshed.Load() != 1 {
		t.Fatalf("names %v refreshed %d", got, f.refreshed.Load())
	}
	// Unchanged: no new refresh.
	s.checkNames(context.Background())
	if f.refreshed.Load() != 1 {
		t.Fatal("refreshed again without a new name")
	}
}

// putKey stores e's public key as u's active key.
func putKey(t *testing.T, st *store.Store, u *store.User, e *openpgp.Entity) {
	t.Helper()
	var b bytes.Buffer
	if err := e.Serialize(&b); err != nil {
		t.Fatal(err)
	}
	err := st.Write(context.Background(), func(tx *store.Tx) error {
		return tx.InsertUserKey(context.Background(), &store.UserKey{UserID: u.ID, Generation: 1,
			Fingerprint: strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint)), Public: b.Bytes(), SealedPrivate: []byte{1}})
	})
	if err != nil {
		t.Fatal(err)
	}
}

func expiringEntity(t *testing.T, email string, made time.Time, lifetime uint32) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity("", "", email, &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA,
		KeyLifetimeSecs: lifetime, Time: func() time.Time { return made }})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// An expired key, or one whose encryption subkey expired, is not published.
func TestMinimalKeyExpired(t *testing.T) {
	now := time.Now()
	e := expiringEntity(t, "one@example.test", now.Add(-2*time.Hour), 3600)
	var b bytes.Buffer
	if err := e.Serialize(&b); err != nil {
		t.Fatal(err)
	}
	if _, err := minimalKeyAt(b.Bytes(), "one@example.test", now.Add(-90*time.Minute)); err != nil {
		t.Fatalf("before expiry: %v", err)
	}
	if _, err := MinimalKey(b.Bytes(), "one@example.test"); err != ErrNoUID {
		t.Fatalf("expired key: %v", err)
	}

	// Primary key valid, encryption subkey expired.
	made := now.Add(-2 * time.Hour)
	e = expiringEntity(t, "one@example.test", made, 0)
	sk := e.Subkeys[0]
	life := uint32(3600)
	sk.Sig.KeyLifetimeSecs = &life
	if err := sk.Sig.SignKey(sk.PublicKey, e.PrivateKey, &packet.Config{Time: func() time.Time { return made }}); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	if err := e.Serialize(&b); err != nil {
		t.Fatal(err)
	}
	if _, err := minimalKeyAt(b.Bytes(), "one@example.test", made.Add(time.Minute)); err != nil {
		t.Fatalf("subkey before expiry: %v", err)
	}
	if _, err := MinimalKey(b.Bytes(), "one@example.test"); err != ErrNoUID {
		t.Fatalf("expired subkey: %v", err)
	}
}

func TestDirectoryExpiredKey(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	dave := env.User("dave@example.test", "correct horse battery")
	putKey(t, env.App.Store, dave, expiringEntity(t, dave.Email, time.Now().Add(-2*time.Hour), 3600))
	path := "/.well-known/openpgpkey/example.test/hu/" + Hash("dave") + "?l=dave"
	if code, _, _ := get(t, env, "openpgpkey.example.test", path); code != http.StatusNotFound {
		t.Fatalf("expired key: HTTP %d, want 404", code)
	}
	if h, err := AutocryptHeader(context.Background(), env.App.Store, dave.ID, dave.Email); err != nil || h != "" {
		t.Fatalf("autocrypt of an expired key: %q %v", h, err)
	}
}

// The Autocrypt keydata carries only the sending address's user ID.
func TestAutocryptMinimalKey(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	erin := env.User("erin@example.test", "correct horse battery")
	e := expiringEntity(t, erin.Email, time.Now().Add(-time.Hour), 0)
	if err := e.AddUserId("", "", "secret-alias@example.test", nil); err != nil {
		t.Fatal(err)
	}
	putKey(t, env.App.Store, erin, e)
	h, err := AutocryptHeader(context.Background(), env.App.Store, erin.ID, erin.Email)
	if err != nil || h == "" {
		t.Fatalf("header: %q %v", h, err)
	}
	_, data, _ := strings.Cut(h, "keydata=")
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(data), ""))
	if err != nil {
		t.Fatal(err)
	}
	k, err := openpgp.ReadEntity(packet.NewReader(bytes.NewReader(raw)))
	if err != nil || len(k.Identities) != 1 || k.Identities["<erin@example.test>"] == nil {
		t.Fatalf("keydata: %v %v", err, k.Identities)
	}
}

// Production (Alpine): the host name resolves to 127.0.0.1 through
// /etc/hosts, while public DNS sends openpgpkey.<domain> (a CNAME to the
// host name) to the public address. The check used to compare against the
// loopback answer only, found nothing and stayed silent.
func TestCertNamesOwnHostLoopback(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("uplance.test")
	env.Domain("casacloner.test")
	env.Domain("elsewhere.test")
	var logs bytes.Buffer
	env.App.Log = slog.New(slog.NewTextHandler(&logs, nil))
	f := &fakeNames{}
	s := newService(env.App)
	s.certNames = f
	own := s.ownHosts[0]
	public := "198.51.100.10"
	s.lookup = func(_ context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case own: // /etc/hosts
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("::1")}}, nil
		case "openpgpkey.uplance.test", "openpgpkey.casacloner.test":
			return []net.IPAddr{{IP: net.ParseIP(public)}}, nil
		case "openpgpkey.elsewhere.test":
			return []net.IPAddr{{IP: net.ParseIP("192.0.2.99")}}, nil
		}
		return nil, &net.DNSError{IsNotFound: true}
	}
	s.cname = func(_ context.Context, host string) (string, error) {
		switch host {
		case "openpgpkey.uplance.test":
			return own + ".", nil
		case "openpgpkey.casacloner.test", "openpgpkey.elsewhere.test":
			return host + ".", nil // A record only
		}
		return "", &net.DNSError{IsNotFound: true}
	}
	s.localAddrs = func() []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr(public)}
	}

	s.checkNames(context.Background())
	got := s.certHosts(context.Background())
	if fmt.Sprint(got) != "[openpgpkey.casacloner.test openpgpkey.uplance.test]" || f.refreshed.Load() != 1 {
		t.Fatalf("names %v refreshed %d\n%s", got, f.refreshed.Load(), logs.String())
	}
	if !strings.Contains(logs.String(), "adding them to the certificate") {
		t.Fatalf("no log line:\n%s", logs.String())
	}

	// Behind NAT (public address not on an interface) the CNAME alone is enough.
	s = newService(env.App)
	s.certNames = f
	s.lookup = func(_ context.Context, h string) ([]net.IPAddr, error) {
		if h == own {
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		}
		return []net.IPAddr{{IP: net.ParseIP(public)}}, nil
	}
	s.cname = func(_ context.Context, host string) (string, error) {
		if host == "openpgpkey.uplance.test" {
			return own, nil
		}
		return host, nil
	}
	s.localAddrs = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("10.0.0.5")} }
	logs.Reset()
	s.checkNames(context.Background())
	if got := s.certHosts(context.Background()); fmt.Sprint(got) != "[openpgpkey.uplance.test]" {
		t.Fatalf("NAT: names %v\n%s", got, logs.String())
	}
	if !strings.Contains(logs.String(), "ownAddrsIgnored") {
		t.Errorf("loopback answer not reported:\n%s", logs.String())
	}

	// Nothing points here: one line with the reason.
	s = newService(env.App)
	s.lookup = func(context.Context, string) ([]net.IPAddr, error) { return nil, &net.DNSError{IsNotFound: true} }
	s.cname = func(context.Context, string) (string, error) { return "", &net.DNSError{IsNotFound: true} }
	s.localAddrs = func() []netip.Addr { return nil }
	logs.Reset()
	s.checkNames(context.Background())
	if out := logs.String(); !strings.Contains(out, "nothing to add") || !strings.Contains(out, "own host unresolved") {
		t.Fatalf("no reason logged:\n%s", out)
	}
}
