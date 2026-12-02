package outbound

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// The trusted flag and the pool limits apply to pool mail only: the same
// account's mail from its platform address (or personal mail from its own
// domain) leaves through the main address with normal scoring and the
// normal limits, and pool volume never uses up the normal limits.
func TestTrustAndLimitsOnlyForPoolMail(t *testing.T) {
	p := poolSetup(t)
	ctx := context.Background()
	p.setPool(p.alice.ID, "bulk")
	if err := p.st.SetTrustedSender(ctx, p.alice.ID, true); err != nil {
		t.Fatal(err)
	}
	if p.q.trustedPoolMail(ctx, p.alice.ID, "") || !p.q.trustedPoolMail(ctx, p.alice.ID, "bulk") {
		t.Fatal("trust not limited to pool mail")
	}
	staff := p.env.User("staff@news.example", pw)
	if !p.q.trustedPoolMail(ctx, staff.ID, "bulk") || p.q.trustedPoolMail(ctx, p.bob.ID, "bulk") {
		t.Fatal("trust not resolved through the paying account")
	}

	// 50 recipients of a new account's mail with a link score bulk=many
	// and account=new-bulk-links: held, unless it is trusted pool mail.
	var rcpts []string
	for i := 0; i < 50; i++ {
		rcpts = append(rcpts, "n"+strconv.Itoa(i)+"@remote.test")
	}
	letter := func(from string) string {
		return "From: " + from + "\r\nTo: list@news.example\r\nSubject: Autumn\r\nPrecedence: bulk\r\nContent-Type: text/plain\r\n\r\n" +
			strings.Repeat("New autumn products and opening hours for the holidays. ", 4) + "https://shop.example/autumn\r\n"
	}
	pool, err := p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "letter@news.example", Rcpts: rcpts, Source: "test"},
		letter("letter@news.example"))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := p.msgPool(pool.ID); got != "bulk" || p.hold(pool.ID) == "held" {
		t.Fatalf("trusted pool mail: pool %q hold %q", got, p.hold(pool.ID))
	}
	main, err := p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "alice@example.test", Rcpts: rcpts, Source: "test"},
		letter("alice@example.test"))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := p.msgPool(main.ID); got != "" || p.hold(main.ID) != "held" {
		t.Fatalf("platform mail of a trusted pool account: pool %q hold %q", got, p.hold(main.ID))
	}

	// Limits: normal 2 per day, pool 200 per day.
	two, many := int64(2), int64(200)
	if err := p.st.SetUserSendLimits(ctx, p.bob.ID, nil, &two); err != nil {
		t.Fatal(err)
	}
	if err := p.st.SetUserPoolSendLimits(ctx, p.bob.ID, nil, &many); err != nil {
		t.Fatal(err)
	}
	p.setPool(p.bob.ID, "bulk")
	if _, err := p.st.CreateDomain(ctx, store.CreateDomainParams{Name: "bob.example", Kind: store.DomainUser, OwnerUserID: p.bob.ID, Verified: true}); err != nil {
		t.Fatal(err)
	}
	send := func(from string, n int, raw string) error {
		var to []string
		for i := 0; i < n; i++ {
			to = append(to, "b"+strconv.Itoa(i)+"@remote.test")
		}
		_, err := p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.bob.ID, MailFrom: from, Rcpts: to, Source: "test"}, raw)
		return err
	}
	if err := send("news@bob.example", 10, newsMsg("news@bob.example", "list@bob.example")); err != nil {
		t.Fatalf("pool mail within the pool limit: %v", err)
	}
	if err := send("bob@example.test", 2, simpleMsg("bob@example.test", "x@remote.test", "hi")); err != nil {
		t.Fatalf("normal mail after a pool send: %v", err)
	}
	var le *submit.LimitError
	if err := send("bob@example.test", 1, simpleMsg("bob@example.test", "x@remote.test", "hi")); !errors.As(err, &le) {
		t.Fatalf("platform mail over the normal limit: %v", err)
	}
	if err := send("support@bob.example", 1, personalMsg("support@bob.example", "x@remote.test")); !errors.As(err, &le) {
		t.Fatalf("personal mail from the pool domain over the normal limit: %v", err)
	}
	if err := send("news@bob.example", 5, newsMsg("news@bob.example", "list@bob.example")); err != nil {
		t.Fatalf("pool mail after the normal limit is used: %v", err)
	}
	if l, err := p.st.PoolLimits(ctx, p.bob.ID); err != nil || l.SendPerDay != 200 || l.SendPerHour != 100 || l.OwnSendPerHour != nil {
		t.Fatalf("PoolLimits = %+v %v", l, err)
	}
}
