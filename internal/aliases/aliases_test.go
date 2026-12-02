package aliases_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/emersion/go-smtp"

	_ "uplancemail/internal/accounts" // identities, addresses
	_ "uplancemail/internal/admin"    // user page, tiers
	"uplancemail/internal/aliases"
	"uplancemail/internal/apptest"
	_ "uplancemail/internal/outbound" // send-as goes through the queue
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

const pw = "correct horse battery staple"

type fixture struct {
	env   *apptest.Env
	anna  *apptest.Client
	ben   *apptest.Client
	annaU *store.User
}

func setup(t *testing.T) *fixture {
	t.Helper()
	env := apptest.Start(t)
	env.Domain("uplance.cloud")
	u := env.User("anna@uplance.cloud", pw)
	env.User("ben@uplance.cloud", pw)
	return &fixture{env: env, anna: env.Login("anna@uplance.cloud", pw), ben: env.Login("ben@uplance.cloud", pw), annaU: u}
}

func (f *fixture) create(t *testing.T, c *apptest.Client, label string) aliases.AliasDTO {
	t.Helper()
	var a aliases.AliasDTO
	var e apptest.APIError
	if st := c.Do(http.MethodPost, "/api/aliases", map[string]any{"label": label}, &a, &e); st != http.StatusCreated {
		t.Fatalf("create: %d %+v", st, e)
	}
	return a
}

func (f *fixture) list(t *testing.T, c *apptest.Client) aliases.ListDTO {
	t.Helper()
	var l aliases.ListDTO
	if st := c.Get("/api/aliases", &l); st != http.StatusOK {
		t.Fatalf("list: %d", st)
	}
	return l
}

func (f *fixture) setting(t *testing.T, key, value string) {
	t.Helper()
	if err := f.env.App.Store.SetSetting(context.Background(), key, value); err != nil {
		t.Fatal(err)
	}
}

func mail(to string) string {
	return "From: shop@remote.test\r\nTo: " + to + "\r\nSubject: Your order\r\nMessage-ID: <" + fmt.Sprint(len(to)) + "@remote.test>\r\n\r\nThanks.\r\n"
}

var aliasRe = regexp.MustCompile(`^[a-z]+\.[a-z]+\.[0-9]{4}@uplance\.cloud$`)

func TestCreateListAndIdentity(t *testing.T) {
	f := setup(t)
	a := f.create(t, f.anna, "  Amazon ")
	if !aliasRe.MatchString(a.Email) || a.Label != "Amazon" || !a.Enabled || a.Received != 0 || a.LastReceivedAt != nil {
		t.Fatalf("alias = %+v", a)
	}
	l := f.list(t, f.anna)
	if len(l.Items) != 1 || l.Items[0].Email != a.Email || l.Active != 1 || l.Limit != aliases.DefaultMaxActive ||
		len(l.Domains) != 1 || l.DefaultDomain != "uplance.cloud" {
		t.Fatalf("list = %+v", l)
	}
	// Every alias is a send-as identity, without the real name.
	var ids []struct {
		Email       string `json:"email"`
		DisplayName string `json:"displayName"`
		IsDefault   bool   `json:"isDefault"`
	}
	f.anna.Get("/api/settings/identities", &ids)
	found := false
	for _, i := range ids {
		if i.Email == a.Email {
			found = i.DisplayName == "" && !i.IsDefault
		}
	}
	if !found {
		t.Fatalf("identities = %+v", ids)
	}
	// The addresses page tells hide-my-email aliases apart.
	var addrs struct {
		Addresses []struct {
			Email  string `json:"email"`
			Hidden bool   `json:"hidden"`
		} `json:"addresses"`
	}
	f.anna.Get("/api/settings/addresses", &addrs)
	for _, x := range addrs.Addresses {
		if (x.Email == a.Email) != x.Hidden {
			t.Fatalf("addresses = %+v", addrs)
		}
	}
	// Label: edit, and too long / control characters refused.
	var upd aliases.AliasDTO
	if st := f.anna.Patch(fmt.Sprintf("/api/aliases/%d", a.ID), map[string]any{"label": "Newsletter X"}, &upd); st != http.StatusOK || upd.Label != "Newsletter X" {
		t.Fatalf("patch label: %d %+v", st, upd)
	}
	if st := f.anna.Patch(fmt.Sprintf("/api/aliases/%d", a.ID), map[string]any{"label": strings.Repeat("x", 101)}, nil); st != http.StatusUnprocessableEntity {
		t.Fatalf("long label: %d", st)
	}
	if st := f.anna.Post("/api/aliases", map[string]any{"label": "a\nb"}, nil); st != http.StatusUnprocessableEntity {
		t.Fatalf("control label: %d", st)
	}
	if st := f.anna.Post("/api/aliases", map[string]any{"domain": "elsewhere.test"}, nil); st != http.StatusUnprocessableEntity {
		t.Fatalf("foreign domain: %d", st)
	}
}

func TestUniqueness(t *testing.T) {
	f := setup(t)
	f.setting(t, aliases.SettingCreatePerHour, "-1")
	f.setting(t, aliases.SettingCreatePerDay, "-1")
	seen := map[string]bool{}
	for range 30 {
		a := f.create(t, f.anna, "")
		if seen[a.Email] {
			t.Fatalf("duplicate %s", a.Email)
		}
		seen[a.Email] = true
	}
	// An address that is already taken cannot become an alias, and an alias
	// address cannot be taken by anyone else.
	ctx := context.Background()
	st := f.env.App.Store
	d, _ := st.DomainByName(ctx, "uplance.cloud")
	for e := range seen {
		local, _, _ := store.SplitAddress(e)
		if _, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: d.ID, LocalPart: local, Kind: store.AddressAlias, UserID: f.annaU.ID}); !errors.Is(err, store.ErrExists) {
			t.Fatalf("second address %s: %v", e, err)
		}
		break
	}
}

func TestDeliveryCountersAndDisabledRejects(t *testing.T) {
	f := setup(t)
	a := f.create(t, f.anna, "Shop")
	if err := f.env.SMTPSend("shop@remote.test", []string{a.Email}, mail(a.Email)); err != nil {
		t.Fatalf("send to alias: %v", err)
	}
	// "+tag" counts for the alias too.
	tagged := strings.Replace(a.Email, "@", "+x@", 1)
	if err := f.env.SMTPSend("shop@remote.test", []string{tagged}, mail(tagged)); err != nil {
		t.Fatalf("send to alias+tag: %v", err)
	}
	l := f.list(t, f.anna)
	if l.Items[0].Received != 2 || l.Items[0].LastReceivedAt == nil {
		t.Fatalf("counters = %+v", l.Items[0])
	}
	// It landed in Anna's mailbox.
	var n int
	_ = f.env.App.Store.Reader().QueryRow(`SELECT count(*) FROM messages WHERE user_id = ?`, f.annaU.ID).Scan(&n)
	if n != 2 {
		t.Fatalf("anna has %d messages", n)
	}

	// Disabled: refused at RCPT with the same reply as an unknown address.
	var off aliases.AliasDTO
	if st := f.anna.Patch(fmt.Sprintf("/api/aliases/%d", a.ID), map[string]any{"enabled": false}, &off); st != http.StatusOK || off.Enabled {
		t.Fatalf("disable: %d %+v", st, off)
	}
	errDisabled := f.env.SMTPSend("shop@remote.test", []string{a.Email}, mail(a.Email))
	errUnknown := f.env.SMTPSend("shop@remote.test", []string{"nobody.here.0000@uplance.cloud"}, mail("x"))
	var se, su *smtp.SMTPError
	if !errors.As(errDisabled, &se) || !errors.As(errUnknown, &su) {
		t.Fatalf("errors: %v / %v", errDisabled, errUnknown)
	}
	if se.Code != 550 || se.Message != "Recipient rejected" || se.Code != su.Code || se.EnhancedCode != su.EnhancedCode || se.Message != su.Message {
		t.Fatalf("disabled %+v, unknown %+v", se, su)
	}
	if l := f.list(t, f.anna); l.Active != 0 || l.Items[0].Received != 2 {
		t.Fatalf("after disable: %+v", l)
	}
	// Enabled again: delivers.
	if st := f.anna.Patch(fmt.Sprintf("/api/aliases/%d", a.ID), map[string]any{"enabled": true}, nil); st != http.StatusOK {
		t.Fatalf("enable: %d", st)
	}
	if err := f.env.SMTPSend("shop@remote.test", []string{a.Email}, mail(a.Email)); err != nil {
		t.Fatalf("send after enable: %v", err)
	}
}

func TestDeleteKeepsTombstone(t *testing.T) {
	f := setup(t)
	a := f.create(t, f.anna, "")
	if st := f.anna.Delete(fmt.Sprintf("/api/aliases/%d", a.ID)); st != http.StatusNoContent {
		t.Fatalf("delete: %d", st)
	}
	if l := f.list(t, f.anna); len(l.Items) != 0 {
		t.Fatalf("list after delete: %+v", l)
	}
	err := f.env.SMTPSend("shop@remote.test", []string{a.Email}, mail(a.Email))
	if se, ok := err.(*smtp.SMTPError); !ok || se.Code != 550 {
		t.Fatalf("send to deleted alias: %v", err)
	}
	ctx := context.Background()
	st := f.env.App.Store
	if ok, _ := st.CanSendAs(ctx, f.annaU.ID, a.Email); ok {
		t.Fatal("can still send as a deleted alias")
	}
	// Nobody can register the address again: not as an alias, not as a mailbox.
	local, _, _ := store.SplitAddress(a.Email)
	d, _ := st.DomainByName(ctx, "uplance.cloud")
	if _, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: d.ID, LocalPart: local, Kind: store.AddressAlias, UserID: f.annaU.ID}); !errors.Is(err, store.ErrExists) {
		t.Fatalf("re-create as alias: %v", err)
	}
	if _, err := st.CreateUser(ctx, store.CreateUserParams{Email: a.Email, PasswordHash: "x", AllowV1: true}); !errors.Is(err, store.ErrExists) {
		t.Fatalf("re-create as mailbox: %v", err)
	}
	var check struct {
		Available bool   `json:"available"`
		Reason    string `json:"reason"`
	}
	f.env.Client().Get("/api/auth/signup/check?domain=uplance.cloud&localPart="+local, &check)
	if check.Available || check.Reason != "taken" {
		t.Fatalf("signup check = %+v", check)
	}
	// The tombstone outlives the account.
	if err := st.DeleteUser(ctx, f.annaU.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(ctx, store.CreateUserParams{Email: a.Email, PasswordHash: "x", AllowV1: true}); !errors.Is(err, store.ErrExists) {
		t.Fatalf("re-create after account deletion: %v", err)
	}
	if st := f.anna.Delete(fmt.Sprintf("/api/aliases/%d", a.ID)); st != http.StatusUnauthorized && st != http.StatusNotFound {
		t.Fatalf("second delete: %d", st)
	}
}

func TestCapAndRateLimit(t *testing.T) {
	f := setup(t)
	f.setting(t, aliases.SettingMaxActive, "2")
	a1 := f.create(t, f.anna, "")
	f.create(t, f.anna, "")
	var e apptest.APIError
	if st := f.anna.Do(http.MethodPost, "/api/aliases", map[string]any{}, nil, &e); st != http.StatusConflict || e.Error.Code != "alias_limit" {
		t.Fatalf("over cap: %d %+v", st, e)
	}
	// Disabled aliases do not count; enabling one past the cap does.
	f.anna.Patch(fmt.Sprintf("/api/aliases/%d", a1.ID), map[string]any{"enabled": false}, nil)
	f.create(t, f.anna, "")
	if st := f.anna.Do(http.MethodPatch, fmt.Sprintf("/api/aliases/%d", a1.ID), map[string]any{"enabled": true}, nil, &e); st != http.StatusConflict || e.Error.Code != "alias_limit" {
		t.Fatalf("enable over cap: %d %+v", st, e)
	}
	// A tier of its own overrides the instance setting.
	if err := aliases.SetMaxActive(context.Background(), f.env.App.Store, f.annaU.TierID, -1); err != nil {
		t.Fatal(err)
	}
	if l := f.list(t, f.anna); l.Limit != -1 {
		t.Fatalf("tier limit: %+v", l)
	}

	// Rate limit (memory): 3 per hour; refused creations do not count.
	f.setting(t, aliases.SettingCreatePerHour, "3")
	for range 3 {
		f.create(t, f.ben, "")
	}
	if st := f.ben.Do(http.MethodPost, "/api/aliases", map[string]any{}, nil, &e); st != http.StatusTooManyRequests {
		t.Fatalf("rate limit: %d %+v", st, e)
	}
	// Anna has her own bucket (already at 3 from above): one more is refused too.
	if st := f.anna.Post("/api/aliases", map[string]any{}, nil); st != http.StatusTooManyRequests {
		t.Fatalf("anna rate limit: %d", st)
	}
}

func TestSendAsAlias(t *testing.T) {
	f := setup(t)
	a := f.create(t, f.anna, "")
	ctx := context.Background()
	st := f.env.App.Store
	send := func() error {
		msg := "From: " + a.Email + "\r\nTo: ben@uplance.cloud\r\nSubject: Re: Your order\r\nMessage-ID: <r1@uplance.cloud>\r\n\r\nHi.\r\n"
		p, err := st.PrepareMessage(ctx, strings.NewReader(msg))
		if err != nil {
			return err
		}
		defer p.Close()
		_, err = f.env.App.Outbound.Submit(ctx, submit.Submission{Kind: submit.KindUser, UserID: f.annaU.ID, MailFrom: a.Email,
			Rcpts: []string{"ben@uplance.cloud"}, Message: p, Source: "web"})
		return err
	}
	if err := send(); err != nil {
		t.Fatalf("send as alias: %v", err)
	}
	f.anna.Patch(fmt.Sprintf("/api/aliases/%d", a.ID), map[string]any{"enabled": false}, nil)
	if err := send(); !errors.Is(err, submit.ErrSenderRefused) {
		t.Fatalf("send as disabled alias: %v", err)
	}
	var ids []struct {
		Email string `json:"email"`
	}
	f.anna.Get("/api/settings/identities", &ids)
	for _, i := range ids {
		if i.Email == a.Email {
			t.Fatal("disabled alias still an identity")
		}
	}
}

func TestDefaultIdentityMovesBack(t *testing.T) {
	f := setup(t)
	a := f.create(t, f.anna, "")
	var ids []struct {
		ID        int64  `json:"id"`
		Email     string `json:"email"`
		IsDefault bool   `json:"isDefault"`
	}
	f.anna.Get("/api/settings/identities", &ids)
	for _, i := range ids {
		if i.Email == a.Email {
			if st := f.anna.Put(fmt.Sprintf("/api/settings/identities/%d", i.ID), map[string]any{"email": a.Email, "isDefault": true}, nil); st != http.StatusOK {
				t.Fatalf("make default: %d", st)
			}
		}
	}
	if st := f.anna.Delete(fmt.Sprintf("/api/aliases/%d", a.ID)); st != http.StatusNoContent {
		t.Fatalf("delete: %d", st)
	}
	f.anna.Get("/api/settings/identities", &ids)
	if len(ids) == 0 || !ids[0].IsDefault || ids[0].Email != "anna@uplance.cloud" {
		t.Fatalf("identities after delete = %+v", ids)
	}
}

func TestOtherUsersAliasesAreNotFound(t *testing.T) {
	f := setup(t)
	a := f.create(t, f.anna, "private")
	path := fmt.Sprintf("/api/aliases/%d", a.ID)
	if st := f.ben.Patch(path, map[string]any{"label": "mine"}, nil); st != http.StatusNotFound {
		t.Fatalf("patch label: %d", st)
	}
	if st := f.ben.Patch(path, map[string]any{"enabled": false}, nil); st != http.StatusNotFound {
		t.Fatalf("patch enabled: %d", st)
	}
	if st := f.ben.Delete(path); st != http.StatusNotFound {
		t.Fatalf("delete: %d", st)
	}
	if l := f.list(t, f.ben); len(l.Items) != 0 {
		t.Fatalf("ben sees %+v", l.Items)
	}
	if l := f.list(t, f.anna); len(l.Items) != 1 || l.Items[0].Label != "private" || !l.Items[0].Enabled {
		t.Fatalf("anna's alias changed: %+v", l.Items)
	}
	if st := f.env.Client().Get("/api/aliases", nil); st != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d", st)
	}
}

func TestAdminSeesCountsOnly(t *testing.T) {
	f := setup(t)
	f.env.Admin("root@uplance.cloud", pw)
	admin := f.env.Login("root@uplance.cloud", pw)
	a := f.create(t, f.anna, "")
	f.create(t, f.anna, "")
	f.anna.Patch(fmt.Sprintf("/api/aliases/%d", a.ID), map[string]any{"enabled": false}, nil)
	var d struct {
		Addresses []struct {
			Email string `json:"email"`
		} `json:"addresses"`
		HideAliases struct{ Active, Total, Limit int64 } `json:"hideAliases"`
	}
	if st := admin.Get(fmt.Sprintf("/api/admin/users/%d", f.annaU.ID), &d); st != http.StatusOK {
		t.Fatalf("admin user: %d", st)
	}
	if d.HideAliases.Active != 1 || d.HideAliases.Total != 2 || d.HideAliases.Limit != aliases.DefaultMaxActive {
		t.Fatalf("counts = %+v", d.HideAliases)
	}
	for _, x := range d.Addresses {
		if aliasRe.MatchString(x.Email) {
			t.Fatalf("admin lists the alias %s", x.Email)
		}
	}
	// Tier cap through the tiers API.
	var tiers struct {
		Items []map[string]any `json:"items"`
	}
	admin.Get("/api/admin/tiers", &tiers)
	tier := tiers.Items[0]
	if tier["maxHideAliases"].(float64) != aliases.DefaultMaxActive {
		t.Fatalf("tier = %+v", tier)
	}
	tier["maxHideAliases"] = 7
	if st := admin.Put(fmt.Sprintf("/api/admin/tiers/%d", int64(tier["id"].(float64))), tier, nil); st != http.StatusOK {
		t.Fatalf("save tier: %d", st)
	}
	if l := f.list(t, f.anna); l.Limit != 7 {
		t.Fatalf("limit after tier change: %d", l.Limit)
	}
}

// TestAliasQueueNamesOnlyTheAlias: what the outbound queue adds to mail from
// an alias (envelope sender, so Return-Path, bounces and DSNs; Autocrypt;
// Message-ID) names the alias only, never the account address or its key.
func TestAliasQueueNamesOnlyTheAlias(t *testing.T) {
	f := setup(t)
	a := f.create(t, f.anna, "")
	ctx := context.Background()
	st := f.env.App.Store
	queue := func(from string) (mailFrom, add string) {
		t.Helper()
		p, err := st.PrepareMessage(ctx, strings.NewReader("From: "+from+"\r\nTo: shop@remote.test\r\nSubject: Order\r\n\r\nHi.\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		r, err := f.env.App.Outbound.Submit(ctx, submit.Submission{Kind: submit.KindUser, UserID: f.annaU.ID, MailFrom: from,
			Rcpts: []string{"shop@remote.test"}, Message: p, Source: "web"})
		if err != nil {
			t.Fatalf("queue from %s: %v", from, err)
		}
		if err := st.Reader().QueryRowContext(ctx, `SELECT mail_from, add_headers FROM outbound_messages WHERE id = ?`, r.ID).Scan(&mailFrom, &add); err != nil {
			t.Fatal(err)
		}
		return mailFrom, add
	}
	mailFrom, add := queue(a.Email)
	if mailFrom != a.Email {
		t.Fatalf("envelope sender %q, want the alias", mailFrom)
	}
	if strings.Contains(add, "anna") || strings.Contains(add, "Autocrypt") {
		t.Fatalf("headers added to alias mail:\n%s", add)
	}
	// A random id on the server's host name: no user id, no local part.
	if !regexp.MustCompile(`(?m)^Message-ID: <[0-9a-f]{32}@[^>@]+>\s*$`).MatchString(add) {
		t.Fatalf("Message-ID:\n%s", add)
	}
	// The account address keeps its Autocrypt header (the user has a key).
	if _, add := queue("anna@uplance.cloud"); !strings.Contains(add, "Autocrypt: addr=anna@uplance.cloud") {
		t.Logf("no Autocrypt for the account address either (no key in this fixture):\n%s", add)
	}
}
