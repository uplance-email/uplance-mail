package domains_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"

	_ "uplancemail/internal/accounts" // setup links (accounts_tokens)
	"uplancemail/internal/apptest"
	"uplancemail/internal/crypt"
	"uplancemail/internal/dkimkeys"
	"uplancemail/internal/domains"
	"uplancemail/internal/store"
)

const pw = "correct horse battery"

type domainDTO struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	DisplayName  string `json:"displayName"`
	Verified     bool   `json:"verified"`
	VerifyToken  string `json:"verifyToken"`
	DKIMSelector string `json:"dkimSelector"`
	DNSStatus    string `json:"dnsStatus"`
}

type record struct {
	Key, Type, Host, Value, Status, Problem, Purpose string
	Required                                         bool
	Found                                            []string
}

type report struct {
	Status  string   `json:"status"`
	Records []record `json:"records"`
	Zone    string   `json:"zone"`
}

func (r report) get(t *testing.T, key string) record {
	t.Helper()
	for _, x := range r.Records {
		if x.Key == key {
			return x
		}
	}
	t.Fatalf("no record %q in report", key)
	return record{}
}

type setup struct {
	env *apptest.Env
	dns *domains.FakeResolver
	c   *apptest.Client
}

func start(t *testing.T) setup {
	t.Helper()
	fake := domains.NewFakeResolver()
	restore := domains.SetResolver(fake)
	t.Cleanup(restore)
	env := apptest.Start(t)
	env.Domain("uplance.test")
	env.User("ann@uplance.test", pw)
	return setup{env: env, dns: fake, c: env.Login("ann@uplance.test", pw)}
}

// addVerified adds name as ann and verifies it through the fake DNS.
func (s setup) addVerified(t *testing.T, name string) domainDTO {
	t.Helper()
	var d domainDTO
	if st := s.c.Post("/api/domains", map[string]string{"name": name}, &d); st != http.StatusCreated {
		t.Fatalf("add %s: HTTP %d", name, st)
	}
	s.dns.SetTXT(d.Name, "v=spf1 -all", d.VerifyToken)
	var res struct {
		Verified bool      `json:"verified"`
		Domain   domainDTO `json:"domain"`
	}
	if st := s.c.Post(path(d.ID, "/verify"), nil, &res); st != http.StatusOK || !res.Verified {
		t.Fatalf("verify %s: HTTP %d %+v", name, st, res)
	}
	return res.Domain
}

// confirmTarget adds addrs to the user's forwarding targets as confirmed
// (what the accounts feature does after the confirmation mail).
func confirmTarget(t *testing.T, st *store.Store, userID int64, addrs ...string) {
	t.Helper()
	ctx := context.Background()
	f, err := st.GetForwarding(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	var list []string
	for _, x := range f.Targets {
		list = append(list, x.Address)
	}
	if err := st.SetForwarding(ctx, userID, f.Enabled, f.KeepCopy, append(list, addrs...)); err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if err := st.SetForwardTargetVerified(ctx, userID, a, true); err != nil {
			t.Fatal(err)
		}
	}
}

func path(id int64, rest string) string {
	return "/api/domains/" + strconv.FormatInt(id, 10) + rest
}

func TestAddVerifyAndDNS(t *testing.T) {
	s := start(t)
	var d domainDTO
	if st := s.c.Post("/api/domains", map[string]string{"name": "Bücher.Example."}, &d); st != http.StatusCreated {
		t.Fatalf("add: HTTP %d", st)
	}
	if d.Name != "xn--bcher-kva.example" || d.DisplayName != "bücher.example" || d.Verified {
		t.Fatalf("added domain = %+v", d)
	}
	if !strings.HasPrefix(d.VerifyToken, store.VerifyTokenPrefix) {
		t.Fatalf("token %q", d.VerifyToken)
	}

	// Not yet published: stays unverified, with an explanation.
	var res struct {
		Verified bool      `json:"verified"`
		Problem  string    `json:"problem"`
		Domain   domainDTO `json:"domain"`
	}
	s.c.Post(path(d.ID, "/verify"), nil, &res)
	if res.Verified || res.Problem == "" {
		t.Fatalf("verify without record = %+v", res)
	}
	// Mail is not accepted for it yet.
	if _, local, _ := s.env.App.Store.LookupAddress(context.Background(), "x@"+d.Name); local {
		t.Fatal("unverified domain is local")
	}

	s.dns.SetTXT(d.Name, "google-site-verification=abc", d.VerifyToken)
	s.c.Post(path(d.ID, "/verify"), nil, &res)
	if !res.Verified || !res.Domain.Verified || !strings.HasPrefix(res.Domain.DKIMSelector, "um") {
		t.Fatalf("verify with record = %+v", res)
	}
	dom, err := s.env.App.Store.DomainByID(context.Background(), d.ID)
	if err != nil || dom.DKIMPrivateKey == "" {
		t.Fatalf("no DKIM key after verification: %v", err)
	}

	// Nothing else published: the required records fail with explanations.
	var rep report
	if st := s.c.Post(path(d.ID, "/dns/check"), nil, &rep); st != http.StatusOK {
		t.Fatalf("check: HTTP %d", st)
	}
	if rep.Status != domains.StatusError {
		t.Fatalf("status = %s", rep.Status)
	}
	for _, k := range []string{"mx", "spf", "dkim", "dmarc"} {
		if r := rep.get(t, k); r.Status != domains.StatusError || r.Problem == "" {
			t.Errorf("%s = %+v", k, r)
		}
	}
	if rep.get(t, "spf").Value != "v=spf1 -all" && !strings.Contains(rep.get(t, "spf").Value, "include:_spf.mail.test") {
		t.Errorf("spf suggestion = %q", rep.get(t, "spf").Value)
	}

	// Wrong MX, then everything right.
	s.dns.SetMX(d.Name, &net.MX{Host: "mx.oldprovider.example.", Pref: 10})
	s.c.Post(path(d.ID, "/dns/check"), nil, &rep)
	if r := rep.get(t, "mx"); r.Status != domains.StatusError || !strings.Contains(r.Problem, "mx.oldprovider.example") {
		t.Fatalf("mx = %+v", r)
	}
	dkimTXT, _ := dkimkeys.TXTRecord(dom.DKIMPrivateKey)
	s.dns.SetMX(d.Name, &net.MX{Host: "mail.test.", Pref: 10})
	s.dns.SetTXT(d.Name, d.VerifyToken, "v=spf1 mx a:mail.test ~all")
	s.dns.SetTXT(dom.DKIMSelector+"._domainkey."+d.Name, dkimTXT)
	s.dns.SetTXT("_dmarc."+d.Name, "v=DMARC1; p=none; rua=mailto:x@"+d.Name)
	s.c.Post(path(d.ID, "/dns/check"), nil, &rep)
	if rep.Status != domains.StatusWarn || rep.get(t, "dmarc").Status != domains.StatusWarn {
		t.Fatalf("p=none should warn: %+v", rep)
	}
	s.dns.SetTXT("_dmarc."+d.Name, "v=DMARC1; p=quarantine; rua=mailto:x@"+d.Name)
	s.c.Post(path(d.ID, "/dns/check"), nil, &rep)
	if rep.Status != domains.StatusOK {
		t.Fatalf("all published but status %s: %+v", rep.Status, rep.Records)
	}
	if !strings.Contains(rep.Zone, "IN\tMX\t10 mail.test.") {
		t.Errorf("zone = %s", rep.Zone)
	}
	// Optional records only warn.
	if r := rep.get(t, "autoconfig"); r.Required || r.Status != domains.StatusWarn {
		t.Errorf("autoconfig = %+v", r)
	}

	// The stored result shows up in the list and in GET .../dns.
	var list struct{ Items []domainDTO }
	s.c.Get("/api/domains", &list)
	if len(list.Items) != 1 || list.Items[0].DNSStatus != domains.StatusOK {
		t.Fatalf("list = %+v", list)
	}
	var stored report
	s.c.Get(path(d.ID, "/dns"), &stored)
	if stored.Status != domains.StatusOK {
		t.Fatalf("stored = %+v", stored.Status)
	}
}

func TestBackgroundRecheckVerifies(t *testing.T) {
	s := start(t)
	var d domainDTO
	s.c.Post("/api/domains", map[string]string{"name": "late.example"}, &d)
	s.dns.SetTXT(d.Name, d.VerifyToken)
	domains.RecheckNow(context.Background())
	dom, err := s.env.App.Store.DomainByID(context.Background(), d.ID)
	if err != nil || !dom.Verified() || dom.DKIMSelector == "" {
		t.Fatalf("after recheck: %+v %v", dom, err)
	}
}

func TestRefusedDomains(t *testing.T) {
	s := start(t)
	for _, name := range []string{"uplance.test", "sub.uplance.test", "mail.test", "gmail.com", "co.uk", "localhost", "not a domain"} {
		var e apptest.APIError
		if st := s.c.Do(http.MethodPost, "/api/domains", map[string]string{"name": name}, nil, &e); st != http.StatusUnprocessableEntity {
			t.Errorf("%s: HTTP %d %+v", name, st, e)
		}
	}
	// Claimed by someone else (pending: a parallel claim, see TestParallelClaims).
	s.env.User("bob@uplance.test", pw)
	bob := s.env.Login("bob@uplance.test", pw)
	var d domainDTO
	s.c.Post("/api/domains", map[string]string{"name": "shared.example"}, &d)
	var e apptest.APIError
	if st := s.c.Do(http.MethodPost, "/api/domains", map[string]string{"name": "shared.example"}, nil, &e); st != http.StatusConflict ||
		e.Error.Code != "already_added" {
		t.Fatalf("own again: HTTP %d %+v", st, e)
	}
	s.addVerified(t, "taken.example")
	if st := bob.Do(http.MethodPost, "/api/domains", map[string]string{"name": "taken.example"}, nil, &e); st != http.StatusConflict ||
		e.Error.Code != "domain_taken" {
		t.Fatalf("verified claim: HTTP %d %+v", st, e)
	}
	// Bob cannot see or touch ann's domain.
	if st := bob.Get(path(d.ID, ""), nil); st != http.StatusNotFound {
		t.Fatalf("other's domain: HTTP %d", st)
	}
	if st := bob.Delete(path(d.ID, "")); st != http.StatusNotFound {
		t.Fatalf("delete other's domain: HTTP %d", st)
	}
}

func TestTierLimits(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	st := s.env.App.Store
	tier, _ := st.DefaultTier(ctx)
	tier.MaxDomains, tier.MaxAliases = 1, 1
	if err := st.SaveTier(ctx, tier); err != nil {
		t.Fatal(err)
	}
	if err := domains.SetMaxMailboxes(ctx, st, tier.ID, 1); err != nil {
		t.Fatal(err)
	}
	d := s.addVerified(t, "one.example")
	var e apptest.APIError
	if code := s.c.Do(http.MethodPost, "/api/domains", map[string]string{"name": "two.example"}, nil, &e); code != http.StatusForbidden ||
		e.Error.Code != "limit_reached" {
		t.Fatalf("second domain: HTTP %d %+v", code, e)
	}
	var lim struct {
		MaxDomains, Domains, MaxMailboxes int64
	}
	s.c.Get("/api/domains/limits", &lim)
	if lim.MaxDomains != 1 || lim.Domains != 1 || lim.MaxMailboxes != 1 {
		t.Fatalf("limits = %+v", lim)
	}

	mb := map[string]any{"localPart": "info", "password": pw}
	if code := s.c.Post(path(d.ID, "/mailboxes"), mb, nil); code != http.StatusCreated {
		t.Fatalf("mailbox: HTTP %d", code)
	}
	mb["localPart"] = "sales"
	if code := s.c.Do(http.MethodPost, path(d.ID, "/mailboxes"), mb, nil, &e); code != http.StatusForbidden {
		t.Fatalf("second mailbox: HTTP %d", code)
	}
	// Quota above the tier's.
	if err := domains.SetMaxMailboxes(ctx, st, tier.ID, -1); err != nil {
		t.Fatal(err)
	}
	mb["quotaBytes"] = tier.QuotaBytes + 1
	if code := s.c.Do(http.MethodPost, path(d.ID, "/mailboxes"), mb, nil, &e); code != http.StatusUnprocessableEntity || e.Error.Fields["quotaBytes"] == "" {
		t.Fatalf("quota: HTTP %d %+v", code, e)
	}

	al := map[string]any{"localPart": "a1", "targets": []string{"ann@uplance.test"}}
	if code := s.c.Post(path(d.ID, "/aliases"), al, nil); code != http.StatusCreated {
		t.Fatalf("alias: HTTP %d", code)
	}
	al["localPart"] = "a2"
	if code := s.c.Do(http.MethodPost, path(d.ID, "/aliases"), al, nil, &e); code != http.StatusForbidden {
		t.Fatalf("second alias: HTTP %d", code)
	}
	// The catch-all does not count.
	al["localPart"] = "*"
	if code := s.c.Post(path(d.ID, "/aliases"), al, nil); code != http.StatusCreated {
		t.Fatalf("catch-all: HTTP %d", code)
	}
}

func TestMailboxesAndAliases(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	var pending domainDTO
	s.c.Post("/api/domains", map[string]string{"name": "pending.example"}, &pending)
	var e apptest.APIError
	if code := s.c.Do(http.MethodPost, path(pending.ID, "/mailboxes"), map[string]any{"localPart": "x", "password": pw}, nil, &e); code != http.StatusConflict {
		t.Fatalf("mailbox on unverified domain: HTTP %d", code)
	}

	d := s.addVerified(t, "acme.example")
	var mb struct {
		ID         int64  `json:"id"`
		Email      string `json:"email"`
		QuotaBytes int64  `json:"quotaBytes"`
		SetupURL   string `json:"setupUrl"`
	}
	if code := s.c.Post(path(d.ID, "/mailboxes"), map[string]any{"localPart": "Info", "displayName": "Info"}, &mb); code != http.StatusCreated {
		t.Fatalf("create mailbox: HTTP %d", code)
	}
	if mb.Email != "info@acme.example" || mb.QuotaBytes == 0 {
		t.Fatalf("mailbox = %+v", mb)
	}
	info := s.env.Setup(mb.SetupURL, pw)
	// A mailbox user does not own the domain.
	if code := info.Get(path(d.ID, "/mailboxes"), nil); code != http.StatusNotFound {
		t.Fatalf("mailbox user sees domain: HTTP %d", code)
	}
	if code := s.c.Post(path(d.ID, "/mailboxes/"+strconv.FormatInt(mb.ID, 10)+"/password"), map[string]string{"password": "another password"}, nil); code != http.StatusNoContent {
		t.Fatalf("reset password: HTTP %d", code)
	}
	loginV2(t, s.env, "info@acme.example", "another password") // on sign-in v2 after the reset
	if code := s.c.Patch(path(d.ID, "/mailboxes/"+strconv.FormatInt(mb.ID, 10)), map[string]any{"quotaBytes": 1 << 20}, &mb); code != http.StatusOK || mb.QuotaBytes != 1<<20 {
		t.Fatalf("set quota: HTTP %d %+v", code, mb)
	}

	// Alias to the mailbox plus an external forward (confirmed by ann under
	// Settings → Forwarding); catch-all to ann.
	ann, _ := s.env.App.Store.UserByEmail(ctx, "ann@uplance.test")
	confirmTarget(t, s.env.App.Store, ann.ID, "out@elsewhere.example")
	var al struct {
		ID      int64    `json:"id"`
		Email   string   `json:"email"`
		Targets []string `json:"targets"`
	}
	if code := s.c.Post(path(d.ID, "/aliases"), map[string]any{"localPart": "hello", "targets": []string{"info@acme.example", "Out@Elsewhere.example"}}, &al); code != http.StatusCreated {
		t.Fatalf("alias: HTTP %d", code)
	}
	if al.Email != "hello@acme.example" || len(al.Targets) != 2 || al.Targets[0] != "info@acme.example" || al.Targets[1] != "out@elsewhere.example" {
		t.Fatalf("alias = %+v", al)
	}
	a, _, err := s.env.App.Store.LookupAddress(ctx, "hello@acme.example")
	if err != nil || a.UserID != mb.ID || len(a.Forwards) != 1 {
		t.Fatalf("lookup alias = %+v %v", a, err)
	}
	if code := s.c.Post(path(d.ID, "/aliases"), map[string]any{"localPart": "*", "targets": []string{"ann@uplance.test"}}, nil); code != http.StatusCreated {
		t.Fatalf("catch-all: HTTP %d", code)
	}
	if a, _, err := s.env.App.Store.LookupAddress(ctx, "whatever@acme.example"); err != nil || a.Kind != store.AddressCatchAll {
		t.Fatalf("catch-all lookup = %+v %v", a, err)
	}
	// Forward-only change.
	if code := s.c.Put(path(d.ID, "/aliases/"+strconv.FormatInt(al.ID, 10)), map[string]any{"targets": []string{"out@elsewhere.example"}, "enabled": false}, &al); code != http.StatusOK {
		t.Fatalf("update alias: HTTP %d", code)
	}
	if len(al.Targets) != 1 || al.Targets[0] != "out@elsewhere.example" {
		t.Fatalf("updated alias = %+v", al)
	}
	if code := s.c.Do(http.MethodPost, path(d.ID, "/aliases"), map[string]any{"localPart": "loop", "targets": []string{"loop@acme.example"}}, nil, &e); code != http.StatusUnprocessableEntity {
		t.Fatalf("self-forward: HTTP %d", code)
	}

	// The domain cannot go while it has mailboxes.
	if code := s.c.Do(http.MethodDelete, path(d.ID, ""), nil, nil, &e); code != http.StatusConflict {
		t.Fatalf("delete with mailboxes: HTTP %d", code)
	}
	if code := s.c.Delete(path(d.ID, "/mailboxes/"+strconv.FormatInt(mb.ID, 10))); code != http.StatusNoContent {
		t.Fatalf("delete mailbox: HTTP %d", code)
	}
	if code := s.c.Delete(path(d.ID, "")); code != http.StatusNoContent {
		t.Fatalf("delete domain: HTTP %d", code)
	}
}

func TestAutoconfig(t *testing.T) {
	s := start(t)
	d := s.addVerified(t, "auto.example")
	get := func(method, url, host, body string) (int, string) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, s.env.URL+url, rd)
		if host != "" {
			req.Host = host
		}
		if body != "" {
			req.Header.Set("Content-Type", "text/xml")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	code, body := get("GET", "/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=bob@"+d.Name, "", "")
	if code != 200 || !strings.Contains(body, "<hostname>mail.test</hostname>") || !strings.Contains(body, "<port>993</port>") ||
		!strings.Contains(body, "%EMAILADDRESS%") || !strings.Contains(body, `<emailProvider id="auto.example">`) {
		t.Fatalf("thunderbird: %d %s", code, body)
	}
	code, body = get("GET", "/mail/config-v1.1.xml", "autoconfig."+d.Name, "")
	if code != 200 || !strings.Contains(body, "<domain>auto.example</domain>") {
		t.Fatalf("thunderbird by host: %d %s", code, body)
	}
	if code, _ = get("GET", "/mail/config-v1.1.xml?emailaddress=a@unknown.example", "", ""); code != 404 {
		t.Fatalf("unknown domain: %d", code)
	}

	req := `<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">
  <Request><EMailAddress>Bob@auto.example</EMailAddress>
  <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema></Request>
</Autodiscover>`
	code, body = get("POST", "/autodiscover/autodiscover.xml", "", req)
	if code != 200 || !strings.Contains(body, "<LoginName>bob@auto.example</LoginName>") || !strings.Contains(body, "<Type>IMAP</Type>") ||
		!strings.Contains(body, "<Server>mail.test</Server>") {
		t.Fatalf("autodiscover: %d %s", code, body)
	}
	if code, _ = get("POST", "/Autodiscover/Autodiscover.xml", "", strings.Replace(req, "auto.example", "nope.example", 1)); code != 404 {
		t.Fatalf("autodiscover unknown: %d", code)
	}

	code, body = get("GET", "/.well-known/mta-sts.txt", "mta-sts."+d.Name, "")
	if code != 200 || !strings.Contains(body, "mx: mail.test") {
		t.Fatalf("mta-sts: %d %s", code, body)
	}

	// Apple profile for the signed-in user.
	r2, _ := http.NewRequest("GET", s.env.URL+"/api/domains/mobileconfig", nil)
	resp, err := s.c.HTTP.Do(r2)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/x-apple-aspen-config" ||
		!strings.Contains(string(b), "<string>ann@uplance.test</string>") {
		t.Fatalf("mobileconfig: %d %s", resp.StatusCode, b)
	}
}

func TestAnonymousRefused(t *testing.T) {
	s := start(t)
	if code := s.env.Client().Get("/api/domains", nil); code != http.StatusUnauthorized {
		t.Fatalf("anonymous: HTTP %d", code)
	}
}

// loginV2 signs in as a sign-in v2 browser does (docs/E2EE.md).
func loginV2(t *testing.T, env *apptest.Env, login, password string) *apptest.Client {
	t.Helper()
	c := env.Client()
	var pre struct {
		Salt []byte          `json:"salt"`
		KDF  json.RawMessage `json:"kdf"`
	}
	if code := c.Post("/api/auth/prelogin", map[string]string{"login": login}, &pre); code != http.StatusOK {
		t.Fatalf("prelogin: HTTP %d", code)
	}
	k, err := crypt.ParseKDF(string(pre.KDF))
	if err != nil {
		t.Fatal(err)
	}
	master, err := crypt.DeriveMaster(password, pre.Salt, k)
	if err != nil {
		t.Fatal(err)
	}
	var sess struct {
		CSRFToken string `json:"csrfToken"`
	}
	if code := c.Post("/api/auth/login", map[string]any{"login": login, "authKey": crypt.AuthKey(master, pre.Salt)}, &sess); code != http.StatusOK {
		t.Fatalf("v2 login as %s: HTTP %d", login, code)
	}
	c.CSRF = sess.CSRFToken
	return c
}

// Changing the local recipient of an alias updates it in place: an older
// alias with a local part that would not be accepted today ("+", created
// before that check) keeps its row, its id and its forwards. It used to be
// deleted and recreated, the recreate failed the new check, and the alias
// and its forwards were gone.
func TestAliasRecipientChangeKeepsOlderAlias(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	d := s.addVerified(t, "acme.example")
	var mb struct {
		ID int64 `json:"id"`
	}
	if code := s.c.Post(path(d.ID, "/mailboxes"), map[string]any{"localPart": "info", "displayName": "Info", "password": pw}, &mb); code != http.StatusCreated {
		t.Fatalf("create mailbox: HTTP %d", code)
	}
	ann, _ := s.env.App.Store.UserByEmail(ctx, "ann@uplance.test")
	confirmTarget(t, s.env.App.Store, ann.ID, "out@elsewhere.example")
	var id int64
	if err := s.env.App.Store.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO addresses (domain_id, local_part, kind, user_id, created_at) VALUES (?, 'old+tag', 'alias', ?, ?)`,
			d.ID, mb.ID, tx.Now())
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		_, err = tx.ExecContext(ctx, `INSERT INTO address_forwards (address_id, target) VALUES (?, 'out@elsewhere.example')`, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var al struct {
		ID      int64    `json:"id"`
		Email   string   `json:"email"`
		Targets []string `json:"targets"`
	}
	var e apptest.APIError
	if code := s.c.Do(http.MethodPut, path(d.ID, "/aliases/"+strconv.FormatInt(id, 10)),
		map[string]any{"targets": []string{"ann@uplance.test", "out@elsewhere.example"}}, &al, &e); code != http.StatusOK {
		t.Fatalf("update alias: HTTP %d %+v", code, e)
	}
	a, err := s.env.App.Store.AddressByID(ctx, id)
	if err != nil || a.LocalPart != "old+tag" || a.UserID != ann.ID || !a.Enabled || len(a.Forwards) != 1 || a.Forwards[0] != "out@elsewhere.example" {
		t.Fatalf("alias after update: %+v %v", a, err)
	}
	if al.ID != id {
		t.Fatalf("answered %+v", al)
	}
}
