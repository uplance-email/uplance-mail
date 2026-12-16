package domains_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/dkimkeys"
	"uplancemail/internal/dmarcreports"
	"uplancemail/internal/domains"
	"uplancemail/internal/domains/mailsec"
	"uplancemail/internal/events"
	"uplancemail/internal/store"
)

type dkimKeyDTO struct {
	ID          int64      `json:"id"`
	Selector    string     `json:"selector"`
	Algorithm   string     `json:"algorithm"`
	State       string     `json:"state"`
	Host        string     `json:"host"`
	Value       string     `json:"value"`
	VerifiedAt  *time.Time `json:"verifiedAt"`
	Problem     string     `json:"problem"`
	RetireAfter *time.Time `json:"retireAfter"`
	RetiredAt   *time.Time `json:"retiredAt"`
}

type dkimStatus struct {
	Stage       string       `json:"stage"`
	Keys        []dkimKeyDTO `json:"keys"`
	AgeDays     int          `json:"ageDays"`
	RotationDue bool         `json:"rotationDue"`
	GraceDays   int          `json:"graceDays"`
	Ed25519     bool         `json:"ed25519"`
	CanManage   bool         `json:"canManage"`
}

func (s dkimStatus) key(t *testing.T, state, alg string) dkimKeyDTO {
	t.Helper()
	for _, k := range s.Keys {
		if k.State == state && k.Algorithm == alg {
			return k
		}
	}
	t.Fatalf("no %s %s key in %+v", state, alg, s.Keys)
	return dkimKeyDTO{}
}

// poste turns a TXT value into what Poste.io published: no v=DKIM1, no k=.
func poste(v string) string {
	_, p, _ := strings.Cut(v, "p=")
	return "p=" + p
}

func TestDKIMRotation(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	st := s.env.App.Store
	d := s.addVerified(t, "rot.example")
	dom, _ := st.DomainByID(ctx, d.ID)
	oldSel, oldPEM := dom.DKIMSelector, dom.DKIMPrivateKey
	oldTXT, _ := dkimkeys.TXTRecord(oldPEM)

	// The existing key is adopted as the active one.
	var ds dkimStatus
	if code := s.c.Get(path(d.ID, "/dkim"), &ds); code != http.StatusOK || ds.Stage != "idle" || !ds.CanManage || ds.GraceDays != 7 {
		t.Fatalf("status: HTTP %d %+v", code, ds)
	}
	if k := ds.key(t, "active", "rsa"); k.Selector != oldSel || k.Value != oldTXT {
		t.Fatalf("adopted key %+v", k)
	}
	var e apptest.APIError
	if code := s.c.Do(http.MethodPost, path(d.ID, "/dkim/activate"), nil, nil, &e); code != http.StatusConflict || e.Error.Code != "no_pending_key" {
		t.Fatalf("activate without rotation: HTTP %d %+v", code, e)
	}

	// Start: a pending key under a new selector; signing is unchanged.
	if code := s.c.Post(path(d.ID, "/dkim/rotate"), nil, &ds); code != http.StatusCreated || ds.Stage != "pending" {
		t.Fatalf("rotate: HTTP %d %+v", code, ds)
	}
	next := ds.key(t, "pending", "rsa")
	if next.Selector == oldSel || next.Host != next.Selector+"._domainkey.rot.example" || !strings.HasPrefix(next.Value, "v=DKIM1; k=rsa; p=") {
		t.Fatalf("pending key %+v", next)
	}
	if code := s.c.Do(http.MethodPost, path(d.ID, "/dkim/rotate"), nil, nil, &e); code != http.StatusConflict || e.Error.Code != "rotation_pending" {
		t.Fatalf("second rotation: HTTP %d %+v", code, e)
	}
	// The DNS page shows the new key next to the current one.
	var rep report
	s.c.Get(path(d.ID, "/dns"), &rep)
	if r := rep.get(t, "dkim:"+next.Selector); r.Value != next.Value || r.Required {
		t.Fatalf("dns page: %+v", r)
	}

	// Not published (or a wrong key published): activation refuses and nothing switches.
	if code := s.c.Do(http.MethodPost, path(d.ID, "/dkim/activate"), nil, nil, &e); code != http.StatusConflict ||
		e.Error.Code != "dkim_not_published" || !strings.Contains(e.Error.Message, "No TXT record") {
		t.Fatalf("activate unpublished: HTTP %d %+v", code, e)
	}
	s.dns.SetTXT(next.Host, oldTXT)
	if code := s.c.Post(path(d.ID, "/dkim/verify"), nil, &ds); code != http.StatusOK || ds.Stage != "pending" ||
		!strings.Contains(ds.key(t, "pending", "rsa").Problem, "different key") {
		t.Fatalf("verify wrong key: HTTP %d %+v", code, ds)
	}
	s.dns.Err = io.ErrUnexpectedEOF // DNS failing: no switch either
	s.dns.SetTXT(next.Host, next.Value)
	if code := s.c.Do(http.MethodPost, path(d.ID, "/dkim/activate"), nil, nil, &e); code != http.StatusConflict || !strings.Contains(e.Error.Message, "lookup") {
		t.Fatalf("activate with DNS failing: HTTP %d %+v", code, e)
	}
	s.dns.Err = nil
	if dom, _ = st.DomainByID(ctx, d.ID); dom.DKIMSelector != oldSel || dom.DKIMPrivateKey != oldPEM {
		t.Fatal("signing key switched without DNS verification")
	}

	// Published Poste.io style (no v=DKIM1): verified, ready, then activated.
	s.dns.SetTXT(next.Host, poste(next.Value))
	if code := s.c.Post(path(d.ID, "/dkim/verify"), nil, &ds); code != http.StatusOK || ds.Stage != "ready" || ds.key(t, "pending", "rsa").VerifiedAt == nil {
		t.Fatalf("verify: HTTP %d %+v", code, ds)
	}
	now := time.Now()
	if code := s.c.Post(path(d.ID, "/dkim/activate"), nil, &ds); code != http.StatusOK || ds.Stage != "idle" {
		t.Fatalf("activate: HTTP %d %+v", code, ds)
	}
	dom, _ = st.DomainByID(ctx, d.ID)
	if dom.DKIMSelector != next.Selector || dom.DKIMPrivateKey == oldPEM {
		t.Fatalf("core key after activation: %s", dom.DKIMSelector)
	}
	if txt, _ := dkimkeys.TXTRecord(dom.DKIMPrivateKey); txt != next.Value {
		t.Fatal("core key is not the published one")
	}
	old := ds.key(t, "retiring", "rsa")
	if old.Selector != oldSel || old.RetireAfter == nil || old.RetireAfter.Sub(now) < 7*24*time.Hour-time.Minute ||
		old.RetireAfter.Sub(now) > 7*24*time.Hour+time.Minute {
		t.Fatalf("retiring key %+v", old)
	}
	if ds.key(t, "active", "rsa").Selector != next.Selector {
		t.Fatal("new key not active")
	}
	// The DNS page keeps the old record during the grace period.
	s.c.Get(path(d.ID, "/dns"), &rep)
	if r := rep.get(t, "dkim:"+oldSel); r.Value != oldTXT || !strings.Contains(r.Purpose, old.RetireAfter.UTC().Format("2006-01-02")) {
		t.Fatalf("old key on dns page: %+v", r)
	}
	if r := rep.get(t, "dkim"); r.Host != next.Selector+"._domainkey.rot.example" {
		t.Fatalf("main dkim record: %+v", r)
	}

	// Housekeeping: nothing happens within the grace period, the key is retired after it.
	domains.DKIMMaintainNow(ctx)
	s.c.Get(path(d.ID, "/dkim"), &ds)
	ds.key(t, "retiring", "rsa")
	domains.SetNow(func() time.Time { return time.Now().Add(8 * 24 * time.Hour) })
	domains.DKIMMaintainNow(ctx)
	s.c.Get(path(d.ID, "/dkim"), &ds)
	if k := ds.key(t, "retired", "rsa"); k.Selector != oldSel || k.RetiredAt == nil {
		t.Fatalf("retired key %+v", k)
	}
	s.c.Get(path(d.ID, "/dns"), &rep)
	for _, r := range rep.Records {
		if r.Key == "dkim:"+oldSel {
			t.Fatal("retired key still on the DNS page")
		}
	}

	// Cancel drops a pending rotation and nothing else.
	domains.SetNow(time.Now)
	s.c.Post(path(d.ID, "/dkim/rotate"), nil, &ds)
	if code := s.c.Delete(path(d.ID, "/dkim/pending")); code != http.StatusOK {
		t.Fatalf("cancel: HTTP %d", code)
	}
	s.c.Get(path(d.ID, "/dkim"), &ds)
	if ds.Stage != "idle" || ds.key(t, "active", "rsa").Selector != next.Selector {
		t.Fatalf("after cancel: %+v", ds)
	}
	if code := s.c.Do(http.MethodDelete, path(d.ID, "/dkim/pending"), nil, nil, &e); code != http.StatusConflict {
		t.Fatalf("cancel twice: HTTP %d", code)
	}

	// Strangers see nothing.
	s.env.User("eve@uplance.test", pw)
	eve := s.env.Login("eve@uplance.test", pw)
	if code := eve.Get(path(d.ID, "/dkim"), nil); code != http.StatusNotFound {
		t.Fatalf("stranger: HTTP %d", code)
	}
	if code := eve.Post(path(d.ID, "/dkim/rotate"), nil, nil); code != http.StatusNotFound {
		t.Fatalf("stranger rotate: HTTP %d", code)
	}
}

// Domain administrators see the rotation state but cannot change it.
func TestDKIMRotationDelegated(t *testing.T) {
	s := start(t)
	d := s.addVerified(t, "deleg.example")
	s.env.User("bob@uplance.test", pw)
	bob := s.env.Login("bob@uplance.test", pw)
	grantVia(t, s.c, bob, d.ID, "bob@uplance.test")
	var ds dkimStatus
	if code := bob.Get(path(d.ID, "/dkim"), &ds); code != http.StatusOK || ds.CanManage {
		t.Fatalf("delegated view: HTTP %d %+v", code, ds)
	}
	if code := bob.Post(path(d.ID, "/dkim/rotate"), nil, nil); code != http.StatusNotFound {
		t.Fatalf("delegated rotate: HTTP %d", code)
	}
}

// Ed25519 dual signing: both records must be published (the Ed25519 one
// with k=ed25519) before the switch; afterwards outbound gets the key.
func TestDKIMRotationEd25519(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	st := s.env.App.Store
	d := s.addVerified(t, "ed.example")
	var ds dkimStatus
	if code := s.c.Post(path(d.ID, "/dkim/rotate"), map[string]bool{"ed25519": true}, &ds); code != http.StatusCreated {
		t.Fatalf("rotate: HTTP %d", code)
	}
	rsa, ed := ds.key(t, "pending", "rsa"), ds.key(t, "pending", "ed25519")
	if !strings.HasPrefix(ed.Value, "v=DKIM1; k=ed25519; p=") || !strings.HasPrefix(ed.Selector, "ed") {
		t.Fatalf("ed25519 key %+v", ed)
	}
	s.dns.SetTXT(rsa.Host, rsa.Value)
	var e apptest.APIError
	if code := s.c.Do(http.MethodPost, path(d.ID, "/dkim/activate"), nil, nil, &e); code != http.StatusConflict {
		t.Fatalf("activate with the ed25519 record missing: HTTP %d", code)
	}
	s.dns.SetTXT(ed.Host, poste(ed.Value)) // without k=ed25519
	if code := s.c.Do(http.MethodPost, path(d.ID, "/dkim/activate"), nil, nil, &e); code != http.StatusConflict || !strings.Contains(e.Error.Message, "k=ed25519") {
		t.Fatalf("activate without k=: HTTP %d %+v", code, e)
	}
	if keys, _ := mailsec.ExtraSigningKeys(ctx, st, d.ID); len(keys) != 0 {
		t.Fatal("ed25519 key signs before activation")
	}
	s.dns.SetTXT(ed.Host, ed.Value)
	if code := s.c.Post(path(d.ID, "/dkim/activate"), nil, &ds); code != http.StatusOK || !ds.Ed25519 {
		t.Fatalf("activate: HTTP %d %+v", code, ds)
	}
	keys, err := mailsec.ExtraSigningKeys(ctx, st, d.ID)
	if err != nil || len(keys) != 1 || keys[0].Selector != ed.Selector {
		t.Fatalf("extra signing keys: %v %+v", err, keys)
	}
	if _, err := dkimkeys.Parse(keys[0].PrivateKey); err != nil {
		t.Fatal(err)
	}
	var rep report
	s.c.Get(path(d.ID, "/dns"), &rep)
	if r := rep.get(t, "dkim:"+ed.Selector); !r.Required || r.Value != ed.Value {
		t.Fatalf("ed25519 record on dns page: %+v", r)
	}
	// A later rotation without Ed25519 retires the Ed25519 key.
	s.c.Post(path(d.ID, "/dkim/rotate"), nil, &ds)
	next := ds.key(t, "pending", "rsa")
	s.dns.SetTXT(next.Host, next.Value)
	if code := s.c.Post(path(d.ID, "/dkim/activate"), nil, &ds); code != http.StatusOK || ds.Ed25519 {
		t.Fatalf("second activation: HTTP %d %+v", code, ds)
	}
	ds.key(t, "retiring", "ed25519")
	if keys, _ := mailsec.ExtraSigningKeys(ctx, st, d.ID); len(keys) != 0 {
		t.Fatal("retired ed25519 key still signs")
	}
}

// Keys older than the rotation age raise one admin alert; nothing switches.
func TestDKIMRotationReminder(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	st := s.env.App.Store
	admin := s.env.Admin("root@uplance.test", pw)
	plat, _ := st.DomainByName(ctx, "uplance.test")
	key, _ := dkimkeys.Generate()
	if err := st.SetDomainDKIM(ctx, plat.ID, "uplance1", key); err != nil {
		t.Fatal(err)
	}
	sub := s.env.App.Bus.Subscribe(admin.ID, 16)
	defer sub.Close()
	domains.DKIMMaintainNow(ctx) // adopts the key, which is new
	domains.SetNow(func() time.Time { return time.Now().Add(400 * 24 * time.Hour) })
	defer domains.SetNow(time.Now)
	domains.DKIMMaintainNow(ctx)
	var got *events.Event
	deadline := time.After(5 * time.Second)
	for got == nil {
		select {
		case ev := <-sub.C:
			if ev.Type == domains.EventDKIMRotationDue {
				got = &ev
			}
		case <-deadline:
			t.Fatal("no rotation reminder")
		}
	}
	if !strings.Contains(mustJSON(t, got.Data), `"domain":"uplance.test"`) {
		t.Fatalf("reminder data: %s", mustJSON(t, got.Data))
	}
	// At most one reminder per 30 days.
	domains.DKIMMaintainNow(ctx)
	select {
	case ev := <-sub.C:
		if ev.Type == domains.EventDKIMRotationDue {
			t.Fatal("reminded twice")
		}
	case <-time.After(200 * time.Millisecond):
	}
	if d, _ := st.DomainByID(ctx, plat.ID); d.DKIMPrivateKey != key {
		t.Fatal("reminder switched the key")
	}
	// A user domain's owner gets a notice with the steps, once per reminder.
	ann, _ := st.UserByEmail(ctx, "ann@uplance.test")
	own, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "own.example", Kind: store.DomainUser, OwnerUserID: ann.ID, Verified: true})
	if err != nil {
		t.Fatal(err)
	}
	ownKey, _ := dkimkeys.Generate()
	if err := st.SetDomainDKIM(ctx, own.ID, "own1", ownKey); err != nil {
		t.Fatal(err)
	}
	domains.SetNow(time.Now)
	domains.DKIMMaintainNow(ctx) // adopts the key
	domains.SetNow(func() time.Time { return time.Now().Add(400 * 24 * time.Hour) })
	domains.DKIMMaintainNow(ctx)
	domains.DKIMMaintainNow(ctx)
	var n int
	var title string
	st.Reader().QueryRowContext(ctx, `SELECT count(*), COALESCE(max(title), '') FROM notices_items WHERE user_id = ? AND kind = 'dkim_rotation_due'`, ann.ID).Scan(&n, &title)
	if n != 1 || !strings.Contains(title, "own.example") {
		t.Fatalf("owner notices: %d %q", n, title)
	}
	adminC := s.env.Login("root@uplance.test", pw)
	var ds dkimStatus
	if code := adminC.Get(path(plat.ID, "/dkim"), &ds); code != http.StatusOK || !ds.RotationDue || !ds.CanManage || ds.AgeDays < 399 {
		t.Fatalf("platform domain status for an admin: HTTP %d %+v", code, ds)
	}
}

// The policy is served for mta-sts.<hosted domain> only, and its id changes
// with the policy.
func TestMTASTSPolicy(t *testing.T) {
	s := start(t)
	d := s.addVerified(t, "sts.example")
	get := func(host string) (int, string, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", s.env.URL+"/.well-known/mta-sts.txt", nil)
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header.Get("Content-Type")
	}
	code, body, ct := get("mta-sts.sts.example")
	if code != 200 || body != "version: STSv1\r\nmode: testing\r\nmx: mail.test\r\nmax_age: 86400\r\n" || !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("policy: %d %q %s", code, body, ct)
	}
	if code, _, _ := get("MTA-STS.uplance.test:443"); code != 200 {
		t.Fatalf("platform domain: %d", code)
	}
	for _, h := range []string{"mta-sts.unknown.example", "sts.example", "mta-sts.mta-sts.sts.example", "mail.test"} {
		if code, _, _ := get(h); code != 404 {
			t.Fatalf("host %s: %d", h, code)
		}
	}
	// A domain that is not verified gets no policy.
	var pend domainDTO
	s.c.Post("/api/domains", map[string]string{"name": "pending.example"}, &pend)
	if code, _, _ := get("mta-sts.pending.example"); code != 404 {
		t.Fatalf("unverified: %d", code)
	}

	var rep report
	s.c.Get(path(d.ID, "/dns"), &rep)
	idTesting := strings.TrimPrefix(rep.get(t, "mta-sts").Value, "v=STSv1; id=")
	if len(idTesting) != 20 {
		t.Fatalf("id %q", idTesting)
	}

	// Admins switch the mode: the policy and its id change.
	s.env.Admin("root@uplance.test", pw)
	root := s.env.Login("root@uplance.test", pw)
	if code := s.c.Put("/api/domains/security", map[string]any{"mtaStsMode": "enforce"}, nil); code != http.StatusForbidden {
		t.Fatalf("non-admin settings: HTTP %d", code)
	}
	var e apptest.APIError
	if code := root.Do(http.MethodPut, "/api/domains/security", map[string]any{"mtaStsMode": "strict"}, nil, &e); code != http.StatusUnprocessableEntity {
		t.Fatalf("bad mode: HTTP %d", code)
	}
	var sec struct {
		Policy struct {
			Mode, ID, Text string
			MaxAge         int
		} `json:"policy"`
		SharedName string `json:"sharedName"`
		Hosts      []struct{ Host, Domain, DNS string }
	}
	if code := root.Put("/api/domains/security", map[string]any{"mtaStsMode": "enforce"}, &sec); code != http.StatusOK ||
		sec.Policy.Mode != "enforce" || sec.Policy.MaxAge != 604800 || sec.Policy.ID == idTesting || sec.SharedName != "_mta-sts.mail.test" {
		t.Fatalf("settings: HTTP %d %+v", code, sec)
	}
	if _, body, _ := get("mta-sts.sts.example"); !strings.Contains(body, "mode: enforce\r\n") || !strings.Contains(body, "max_age: 604800") {
		t.Fatalf("policy after switch: %q", body)
	}
	s.c.Get(path(d.ID, "/dns"), &rep)
	if v := rep.get(t, "mta-sts").Value; v != "v=STSv1; id="+sec.Policy.ID {
		t.Fatalf("dns page id %q, want %s", v, sec.Policy.ID)
	}

	// DNS check: an outdated id is flagged, the current one passes; the
	// policy host may be a CNAME or A records with the web host's addresses.
	s.dns.SetMX(d.Name, mx("mail.test", 10))
	s.dns.SetTXT("_mta-sts."+d.Name, "v=STSv1; id="+idTesting)
	s.dns.SetHost("mail.test", "192.0.2.10")
	s.dns.SetHost("mta-sts."+d.Name, "192.0.2.10")
	s.c.Post(path(d.ID, "/dns/check"), nil, &rep)
	if r := rep.get(t, "mta-sts"); r.Status != "warn" || !strings.Contains(r.Problem, "outdated id") {
		t.Fatalf("outdated id: %+v", r)
	}
	if r := rep.get(t, "mta-sts-host"); r.Status != "ok" {
		t.Fatalf("A record host: %+v", r)
	}
	s.dns.SetTXT("_mta-sts."+d.Name, "v=STSv1; id="+sec.Policy.ID)
	s.dns.SetHost("mta-sts."+d.Name, "198.51.100.7")
	s.c.Post(path(d.ID, "/dns/check"), nil, &rep)
	if r := rep.get(t, "mta-sts"); r.Status != "ok" {
		t.Fatalf("current id: %+v", r)
	}
	if r := rep.get(t, "mta-sts-host"); r.Status != "error" {
		t.Fatalf("A record elsewhere: %+v", r)
	}
	s.dns.SetCNAME("mta-sts."+d.Name, "mail.test.")
	s.c.Post(path(d.ID, "/dns/check"), nil, &rep)
	if r := rep.get(t, "mta-sts-host"); r.Status != "ok" {
		t.Fatalf("CNAME host: %+v", r)
	}
	// An MX outside the enforced policy is an error on the MTA-STS record.
	s.dns.SetMX(d.Name, mx("mx.elsewhere.example", 10))
	s.c.Post(path(d.ID, "/dns/check"), nil, &rep)
	if r := rep.get(t, "mta-sts"); r.Status != "error" || !strings.Contains(r.Problem, "mx.elsewhere.example") {
		t.Fatalf("mx outside policy: %+v", r)
	}

	// The hosts list for certificates: only names whose DNS points here.
	root.Get("/api/domains/security", &sec)
	found := false
	for _, h := range sec.Hosts {
		if h.Host == "mta-sts.sts.example" {
			found = h.DNS == "ok"
		}
	}
	if !found {
		t.Fatalf("hosts: %+v", sec.Hosts)
	}
	if hosts := domains.MTASTSHosts(context.Background()); len(hosts) != 1 || hosts[0] != "mta-sts.sts.example" {
		t.Fatalf("MTASTSHosts = %v", hosts)
	}
}

// The TLS-RPT record suggests the DMARC report mailbox when one is set.
func TestTLSRPTRecord(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	d := s.addVerified(t, "rpt.example")
	var rep report
	s.c.Get(path(d.ID, "/dns"), &rep)
	if v := rep.get(t, "tls-rpt").Value; v != "v=TLSRPTv1; rua=mailto:postmaster@rpt.example" {
		t.Fatalf("default: %q", v)
	}
	if err := s.env.App.Store.SetSetting(ctx, mailsec.ReportMailboxesSetting, `["dmarc@other.example","reports@uplance.test"]`); err != nil {
		t.Fatal(err)
	}
	s.c.Get(path(d.ID, "/dns"), &rep)
	if v := rep.get(t, "tls-rpt").Value; v != "v=TLSRPTv1; rua=mailto:dmarc@other.example" {
		t.Fatalf("report mailbox: %q", v)
	}
	if v := mailsec.TLSRPTRecord(ctx, s.env.App.Store, s.env.Cfg, "uplance.test"); v != "v=TLSRPTv1; rua=mailto:reports@uplance.test" {
		t.Fatalf("own-domain mailbox preferred: %q", v)
	}
	s.dns.SetTXT("_smtp._tls."+d.Name, "v=TLSRPTv1;")
	s.c.Post(path(d.ID, "/dns/check"), nil, &rep)
	if r := rep.get(t, "tls-rpt"); r.Status != "error" || !strings.Contains(r.Problem, "rua") {
		t.Fatalf("no rua: %+v", r)
	}
	s.dns.SetTXT("_smtp._tls."+d.Name, "v=TLSRPTv1; rua=mailto:tls@rpt.example")
	s.c.Post(path(d.ID, "/dns/check"), nil, &rep)
	if r := rep.get(t, "tls-rpt"); r.Status != "ok" {
		t.Fatalf("own rua: %+v", r)
	}
}

func TestPolicyID(t *testing.T) {
	a := mailsec.BuildPolicy("testing", []string{"mail.example"}, 86400)
	b := mailsec.BuildPolicy("enforce", []string{"mail.example"}, 86400)
	c := mailsec.BuildPolicy("testing", []string{"mail.example", "mx2.example"}, 86400)
	if a.ID == b.ID || a.ID == c.ID || a.ID != mailsec.BuildPolicy("testing", []string{"mail.example"}, 86400).ID {
		t.Fatal("policy id must follow the policy text")
	}
	for _, tc := range []struct {
		pat, host string
		ok        bool
	}{{"mail.example", "MAIL.example.", true}, {"*.example", "mx.example", true}, {"*.example", "a.b.example", false},
		{"*.example", "example", false}, {"mail.example", "mail2.example", false}} {
		if mailsec.MXMatches(tc.pat, tc.host) != tc.ok {
			t.Errorf("MXMatches(%q, %q) != %v", tc.pat, tc.host, tc.ok)
		}
	}
}

func mx(host string, pref uint16) *net.MX { return &net.MX{Host: host + ".", Pref: pref} }

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The settings key mailsec reads is the one dmarcreports writes.
func TestReportMailboxesSetting(t *testing.T) {
	if mailsec.ReportMailboxesSetting != dmarcreports.SettingMailboxes {
		t.Fatal("mailsec.ReportMailboxesSetting differs from dmarcreports.SettingMailboxes")
	}
}
