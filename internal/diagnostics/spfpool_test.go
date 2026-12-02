package diagnostics

import (
	"context"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/outbound/sendpool"
	"uplancemail/internal/store"
)

// A customer domain whose owner sends through a sending pool is checked for
// the pool's addresses too: the old a:<mx host> covers only the main
// address, the include covers all of them.
func TestDomainSPFPool(t *testing.T) {
	s := start(t, apptest.WithEnv(sendpool.Env, "bulk=198.51.100.57/out1.mail.test"))
	ctx := context.Background()
	st := s.env.App.Store
	s.env.Domain("uplance.test")
	owner := s.env.User("owner@uplance.test", pw)
	d, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "shop.example", Kind: store.DomainUser, OwnerUserID: owner.ID, Verified: true})
	if err != nil {
		t.Fatal(err)
	}
	z := s.fn.dns
	z.A("mail.test", ourIP)
	z.MX(d.Name, 10, "mail.test")
	z.TXT(d.Name, "v=spf1 a:mail.test -all")
	s.refreshNet()

	// No pool: nothing extra to check.
	rep := s.svc.CheckDomain(ctx, d.Name, d)
	for _, c := range rep.Checks {
		if c.ID == "spf-pool" {
			t.Fatal("pool check without a pool")
		}
	}
	bulk := "bulk"
	if err := st.SetUserSendPool(ctx, owner.ID, &bulk); err != nil {
		t.Fatal(err)
	}
	rep = s.svc.CheckDomain(ctx, d.Name, d)
	wantStatus(t, rep, "spf-authorized", OK)
	if c := wantStatus(t, rep, "spf-pool", Fail); !strings.Contains(c.Fix, "include:_spf.mail.test") || !strings.Contains(strings.Join(c.Found, " "), "out1.mail.test") {
		t.Errorf("pool check: %+v", c)
	}

	z.TXT("_spf.mail.test", "v=spf1 ip4:"+ourIP+" ip4:198.51.100.57 -all")
	z.Set(d.Name, TypeTXT, RR{Text: "v=spf1 include:_spf.mail.test -all"})
	s.refreshNet()
	rep = s.svc.CheckDomain(ctx, d.Name, d)
	wantStatus(t, rep, "spf", OK)
	wantStatus(t, rep, "spf-authorized", OK)
	wantStatus(t, rep, "spf-pool", OK)

	// A pool that is not configured is pointed out.
	ghost := "ghost"
	if err := st.SetUserSendPool(ctx, owner.ID, &ghost); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, s.svc.CheckDomain(ctx, d.Name, d), "spf-pool", Warn)
}
