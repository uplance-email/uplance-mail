package outbound

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/emersion/go-msgauth/dkim"

	"uplancemail/internal/crypt"
	"uplancemail/internal/dane"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
	"uplancemail/internal/wkd"
)

// fakeDANE is a validating resolver: answers by "name/type", with AD.
type fakeDANE struct {
	mu   sync.Mutex
	ans  map[string]*dane.Answer
	fail map[string]error
}

func (f *fakeDANE) set(name string, qtype uint16, ad bool, data ...[]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ans[dkey(name, qtype)] = &dane.Answer{AD: ad, Data: data}
}

// setMX answers the MX query of domain with one MX host.
func (f *fakeDANE) setMX(domain string, ad bool, host string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ans[dkey(domain, dane.TypeMX)] = &dane.Answer{AD: ad, MX: []*net.MX{{Host: host + ".", Pref: 10}}}
}

// setCNAME makes host an alias of target (as seen in the answer to an A query).
func (f *fakeDANE) setCNAME(host string, ad bool, target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ans[dkey(host, typeA)] = &dane.Answer{AD: ad, Target: target}
}

func (f *fakeDANE) Query(_ context.Context, name string, qtype uint16) (*dane.Answer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := dkey(name, qtype)
	if err := f.fail[k]; err != nil {
		return nil, err
	}
	if a := f.ans[k]; a != nil {
		return a, nil
	}
	return &dane.Answer{}, nil
}

func dkey(name string, qtype uint16) string {
	return fmt.Sprintf("%s/%d", strings.TrimSuffix(name, "."), qtype)
}

func wire(t dane.TLSA) []byte { return append([]byte{t.Usage, t.Selector, t.MatchingType}, t.Data...) }

// daneSetup: the fake MX presents a self-signed certificate for mx.dane.test
// that WebPKI does not trust (no roots), so only DANE can authenticate it.
func daneSetup(t *testing.T) (*harness, *fakeDANE, *x509.Certificate) {
	t.Helper()
	cfg := selfSigned(t, "mx.dane.test")
	h := setup(t, cfg)
	leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeDANE{ans: map[string]*dane.Answer{}, fail: map[string]error{}}
	h.q.setNet(netDeps{resolver: h.res, dialer: fakeDialer{h.mx.addr}, fetcher: fakeFetcher{}, allowPrivate: true, dane: d})
	return h, d, leaf
}

func TestDANEOutbound(t *testing.T) {
	h, d, leaf := daneSetup(t)
	good := dane.RecordFor(leaf)
	other := selfSigned(t, "mx.dane.test")
	otherLeaf, _ := x509.ParseCertificate(other.Certificates[0].Certificate[0])
	bad := dane.RecordFor(otherLeaf)

	for dom, rec := range map[string]dane.TLSA{"ok.test": good, "bad.test": bad, "insecure.test": bad, "fail.test": good} {
		d.setMX(dom, dom != "insecure.test", "mx."+dom)
		d.set("_25._tcp.mx."+dom, dane.TypeTLSA, true, wire(rec))
	}
	d.fail[dkey("_25._tcp.mx.fail.test", dane.TypeTLSA)] = dane.ErrServFail
	// A host whose TLS failed before is normally tried in plaintext; never under DANE.
	h.q.tlsBad.mark("mx.ok.test", time.Now())

	rec, err := h.userSubmit("alice@example.test", []string{"a@ok.test", "b@bad.test", "c@insecure.test", "d@fail.test"},
		simpleMsg("alice@example.test", "a@ok.test", "dane"))
	if err != nil {
		t.Fatal(err)
	}
	// DANE-EE match: delivered over TLS although WebPKI does not trust the certificate.
	if s := h.waitRcpt(rec.ID, "a@ok.test", func(s rcptState) bool { return s.status != "queued" || s.attempts > 0 }); s.status != "delivered" {
		t.Fatalf("DANE match: %+v", s)
	}
	for _, m := range h.mx.received() {
		if m.rcpts[0] == "a@ok.test" && !m.tls {
			t.Error("DANE domain delivered without TLS")
		}
	}
	// Mismatch: deferred, never plaintext or unverified TLS.
	if s := h.waitRcpt(rec.ID, "b@bad.test", func(s rcptState) bool { return s.attempts > 0 }); s.status != "queued" ||
		s.lastStatus != "4.7.5" || !strings.Contains(s.lastError, "DANE") {
		t.Errorf("DANE mismatch must defer: %+v", s)
	}
	// MX not DNSSEC-validated: TLSA records are not used; delivered as today.
	h.waitRcpt(rec.ID, "c@insecure.test", func(s rcptState) bool { return s.status == "delivered" })
	// TLSA lookup failure: the host is skipped.
	if s := h.waitRcpt(rec.ID, "d@fail.test", func(s rcptState) bool { return s.attempts > 0 }); s.status != "queued" ||
		!strings.Contains(s.lastError, "TLSA lookup") {
		t.Errorf("TLSA lookup failure must defer: %+v", s)
	}
	for _, m := range h.mx.received() {
		if m.rcpts[0] == "b@bad.test" || m.rcpts[0] == "d@fail.test" {
			t.Errorf("delivered to %s", m.rcpts[0])
		}
	}
	waitFor(t, "TLS results", func() bool { return len(h.tlsResults("bad.test")) > 0 })
	if got := h.tlsResults("bad.test"); got["no-policy-found|mx.bad.test|tlsa-invalid"] != 1 {
		t.Errorf("bad.test results: %v", got)
	}
}

// DANE requires STARTTLS: a server without it is not used.
func TestDANERequiresSTARTTLS(t *testing.T) {
	h := setup(t, nil)
	d := &fakeDANE{ans: map[string]*dane.Answer{}, fail: map[string]error{}}
	h.q.setNet(netDeps{resolver: h.res, dialer: fakeDialer{h.mx.addr}, fetcher: fakeFetcher{}, allowPrivate: true, dane: d})
	d.setMX("plain.test", true, "mx.plain.test")
	d.set("_25._tcp.mx.plain.test", dane.TypeTLSA, true, wire(dane.TLSA{Usage: 3, Selector: 1, MatchingType: 1, Data: make([]byte, 32)}))
	rec, err := h.userSubmit("alice@example.test", []string{"a@plain.test", "carol@remote.test"}, simpleMsg("alice@example.test", "a@plain.test", "x"))
	if err != nil {
		t.Fatal(err)
	}
	if s := h.waitRcpt(rec.ID, "a@plain.test", func(s rcptState) bool { return s.attempts > 0 }); s.status != "queued" ||
		!strings.Contains(s.lastError, "required by DANE") {
		t.Fatalf("no STARTTLS under DANE: %+v", s)
	}
	// Without TLSA records nothing changes: plaintext delivery still works.
	h.waitRcpt(rec.ID, "carol@remote.test", func(s rcptState) bool { return s.status == "delivered" })
}

// recordingResolver notes which hosts' addresses were looked up.
type recordingResolver struct {
	*fakeResolver
	mu    sync.Mutex
	hosts []string
}

func (r *recordingResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	r.mu.Lock()
	r.hosts = append(r.hosts, host)
	r.mu.Unlock()
	return r.fakeResolver.LookupIPAddr(ctx, host)
}

func (r *recordingResolver) looked(host string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, h := range r.hosts {
		if h == host {
			return true
		}
	}
	return false
}

// H1: with DANE on, the MX hosts come from the validating resolver's
// answer. A spoofed MX from the system resolver (which would carry no TLSA
// records and so get opportunistic TLS) is never used.
func TestDANEMXFromValidatingResolver(t *testing.T) {
	h, d, leaf := daneSetup(t)
	rr := &recordingResolver{fakeResolver: h.res}
	h.q.setNet(netDeps{resolver: rr, dialer: fakeDialer{h.mx.addr}, fetcher: fakeFetcher{}, allowPrivate: true, dane: d})
	h.res.mx["ok.test"] = []*net.MX{{Host: "mx.evil.test.", Pref: 1}}
	d.setMX("ok.test", true, "mx.ok.test")
	d.set("_25._tcp.mx.ok.test", dane.TypeTLSA, true, wire(dane.RecordFor(leaf)))

	rec, err := h.userSubmit("alice@example.test", []string{"a@ok.test"}, simpleMsg("alice@example.test", "a@ok.test", "h1"))
	if err != nil {
		t.Fatal(err)
	}
	if s := h.waitRcpt(rec.ID, "a@ok.test", func(s rcptState) bool { return s.status != "queued" || s.attempts > 0 }); s.status != "delivered" {
		t.Fatalf("validated MX: %+v", s)
	}
	if rr.looked("mx.evil.test") || !rr.looked("mx.ok.test") {
		t.Fatalf("hosts looked up: %v", rr.hosts)
	}
	waitFor(t, "TLS results", func() bool { return len(h.tlsResults("ok.test")) > 0 })
	if got := h.tlsResults("ok.test"); got["no-policy-found|mx.ok.test|success"] != 1 || len(got) != 1 {
		t.Errorf("ok.test results: %v", got)
	}
}

// L6: a secure CNAME of the MX host is expanded for the TLSA lookup, with
// fallback to the MX name; an insecure expansion is ignored.
func TestDANECNAMEExpansion(t *testing.T) {
	h, d, leaf := daneSetup(t)
	good := wire(dane.RecordFor(leaf))
	other := selfSigned(t, "mx.dane.test")
	otherLeaf, _ := x509.ParseCertificate(other.Certificates[0].Certificate[0])
	bad := wire(dane.RecordFor(otherLeaf))
	for _, dom := range []string{"exp.test", "first.test", "back.test", "ins.test"} {
		d.setMX(dom, true, "alias."+dom)
	}
	// Expanded name has the records.
	d.setCNAME("alias.exp.test", true, "real.exp.test")
	d.set("_25._tcp.real.exp.test", dane.TypeTLSA, true, good)
	// Expanded name is tried first: its mismatching record wins over the original's.
	d.setCNAME("alias.first.test", true, "real.first.test")
	d.set("_25._tcp.real.first.test", dane.TypeTLSA, true, bad)
	d.set("_25._tcp.alias.first.test", dane.TypeTLSA, true, good)
	// No records at the expanded name: the original name's are used.
	d.setCNAME("alias.back.test", true, "real.back.test")
	d.set("_25._tcp.alias.back.test", dane.TypeTLSA, true, bad)
	// Insecure chain: the expanded name is not used at all.
	d.setCNAME("alias.ins.test", false, "real.ins.test")
	d.set("_25._tcp.real.ins.test", dane.TypeTLSA, true, bad)

	rec, err := h.userSubmit("alice@example.test", []string{"a@exp.test", "b@first.test", "c@back.test", "d@ins.test"},
		simpleMsg("alice@example.test", "a@exp.test", "cname"))
	if err != nil {
		t.Fatal(err)
	}
	if s := h.waitRcpt(rec.ID, "a@exp.test", func(s rcptState) bool { return s.status != "queued" || s.attempts > 0 }); s.status != "delivered" {
		t.Errorf("expanded TLSA: %+v", s)
	}
	h.waitRcpt(rec.ID, "d@ins.test", func(s rcptState) bool { return s.status == "delivered" })
	for _, r := range []string{"b@first.test", "c@back.test"} {
		if s := h.waitRcpt(rec.ID, r, func(s rcptState) bool { return s.attempts > 0 }); s.status != "queued" || s.lastStatus != "4.7.5" {
			t.Errorf("%s must defer on mismatch: %+v", r, s)
		}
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

// autocryptOf returns the unfolded Autocrypt field of a message ("" if none).
func autocryptOf(data []byte) string {
	head, _, _ := bytes.Cut(data, []byte("\r\n\r\n"))
	lines := strings.Split(string(head), "\r\n")
	for i, l := range lines {
		if !strings.HasPrefix(strings.ToLower(l), "autocrypt:") {
			continue
		}
		v := l
		for _, c := range lines[i+1:] {
			if !strings.HasPrefix(c, " ") && !strings.HasPrefix(c, "\t") {
				break
			}
			if len(c) > 78 {
				return "overlong line"
			}
			v += c
		}
		return v
	}
	return ""
}

func TestAutocryptHeader(t *testing.T) {
	h := setup(t, selfSigned(t, "mx.remote.test"))
	ctx := context.Background()
	giveKey(t, h.st, h.alice)
	if _, err := h.userSubmit("alice@example.test", []string{"carol@remote.test"}, simpleMsg("alice@example.test", "carol@remote.test", "ac")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "delivery", func() bool { return len(h.mx.received()) == 1 })
	got := h.mx.received()[0]
	ac := autocryptOf(got.data)
	prefix := "Autocrypt: addr=alice@example.test; prefer-encrypt=mutual; keydata="
	if !strings.HasPrefix(ac, prefix) {
		t.Fatalf("header: %q", ac)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.TrimPrefix(ac, prefix), " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	e, err := openpgp.ReadEntity(packet.NewReader(bytes.NewReader(raw)))
	if err != nil || len(e.Identities) != 1 || len(e.Subkeys) != 1 {
		t.Fatalf("keydata: %v %+v", err, e)
	}
	// Added before signing: the DKIM signature covers it (h= lists Autocrypt).
	vs, err := dkim.VerifyWithOptions(bytes.NewReader(got.data), &dkim.VerifyOptions{LookupTXT: func(name string) ([]string, error) {
		return []string{h.txt}, nil
	}})
	if err != nil || len(vs) != 1 || vs[0].Err != nil {
		t.Fatalf("dkim: %v %+v", err, vs)
	}
	if !strings.Contains(strings.ToLower(string(got.data)), ":autocrypt") {
		t.Error("Autocrypt is not in the signed header list")
	}

	// A client's own header is kept, not doubled.
	own := strings.Replace(simpleMsg("alice@example.test", "carol@remote.test", "own"), "Subject:", "Autocrypt: addr=alice@example.test; keydata=AAAA\r\nSubject:", 1)
	if _, err := h.userSubmit("alice@example.test", []string{"carol@remote.test"}, own); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "delivery", func() bool { return len(h.mx.received()) == 2 })
	if n := strings.Count(strings.ToLower(string(h.mx.received()[1].data)), "\nautocrypt:"); n != 1 {
		t.Fatalf("own header: %d fields", n)
	}

	// Opted out: no header.
	if err := wkd.SavePrefs(ctx, h.st, h.alice.ID, wkd.Prefs{WKD: true, Autocrypt: false}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.userSubmit("alice@example.test", []string{"carol@remote.test"}, simpleMsg("alice@example.test", "carol@remote.test", "off")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "delivery", func() bool { return len(h.mx.received()) == 3 })
	if ac := autocryptOf(h.mx.received()[2].data); ac != "" {
		t.Fatalf("opted out but got %q", ac)
	}
	// A user without a key: no header.
	if _, err := h.submit(submit.Submission{Kind: submit.KindUser, UserID: h.bob.ID, MailFrom: "bob@example.test",
		Rcpts: []string{"carol@remote.test"}, Source: "test"}, simpleMsg("bob@example.test", "carol@remote.test", "nokey")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "delivery", func() bool { return len(h.mx.received()) == 4 })
	if ac := autocryptOf(h.mx.received()[3].data); ac != "" {
		t.Fatalf("no key but got %q", ac)
	}
}
