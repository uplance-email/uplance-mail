package smtpin_test

import (
	"context"
	"net"
	"testing"

	"github.com/emersion/go-smtp"

	"uplancemail/internal/apptest"
	"uplancemail/internal/delivery"
	"uplancemail/internal/smtpin"
	"uplancemail/internal/store"
)

// Without an outbound queue an address that also forwards outside is
// deferred at RCPT (451), even when it files a local copy too: accepting it
// would deliver the copy and silently drop the forward.
func TestMixedRouteNeedsOutbound(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
	d := env.Domain("example.test")
	alice := env.User("alice@example.test", "correct horse battery")
	if _, err := env.App.Store.CreateAddress(ctx, store.CreateAddressParams{DomainID: d.ID, LocalPart: "team",
		Kind: store.AddressAlias, UserID: alice.ID, Forwards: []string{"ext@remote.test"}}); err != nil {
		t.Fatal(err)
	}
	// A delivery service of its own: no outbound installed, no forward
	// confirmation hook (the target counts as confirmed).
	dl := delivery.New(env.App.Store, nil, nil)
	if r, err := dl.Resolve(ctx, "team@example.test"); err != nil || len(r.Users) != 1 || len(r.External) != 1 {
		t.Fatalf("route: %+v %v", r, err)
	}
	srv := smtpin.New(env.App.Store, dl, nil, smtpin.Options{Hostname: "mx.test", SpoolDir: t.TempDir()})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Shutdown(context.Background()) })

	c, err := smtp.Dial(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Hello("remote.test"); err != nil {
		t.Fatal(err)
	}
	if err := c.Mail("r@remote.test", nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("team@example.test", nil); smtpCode(err) != 451 {
		t.Fatalf("mixed route without outbound: %v, want 451", err)
	}
	// A plain mailbox is not affected.
	if err := c.Rcpt("alice@example.test", nil); err != nil {
		t.Fatalf("mailbox without outbound: %v", err)
	}
}
