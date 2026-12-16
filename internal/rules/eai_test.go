package rules

import (
	"context"
	"slices"
	"strings"
	"testing"

	"uplancemail/internal/delivery"
	"uplancemail/internal/store"
)

// TestInternationalSender: a forward of mail from a sender with a UTF-8
// local part (RFC 6531) would carry a UTF-8 SRS address no bounce can
// reach, so such mail is filed even under a forward-only rule (not
// deferred for days, not lost); mail from everyone else is forwarded as
// before. The vacation reply goes out (null sender, raw UTF-8 To field;
// the queue sends it with SMTPUTF8).
func TestInternationalSender(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	if err := e.st.SetForwarding(ctx, e.alice.ID, true, false, []string{"alice@gmail.example"}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetForwardTargetVerified(ctx, e.alice.ID, "alice@gmail.example", true); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetVacation(ctx, &store.Vacation{UserID: e.alice.ID, Enabled: true, Subject: "Away", BodyText: "away", IntervalDays: 1}); err != nil {
		t.Fatal(err)
	}

	const sender = "jörg@bücher.example"
	if err := e.SMTPSendUTF8(sender, to, msg("Jörg <"+sender+">", "grüße", "")); err != nil {
		t.Fatalf("forward-only, internationalized sender: %v", err)
	}
	subs := e.out.take()
	if len(subs) != 1 || subs[0].Source != "vacation" || !slices.Equal(subs[0].Rcpts, []string{sender}) ||
		!strings.Contains(subs[0].Raw, "\r\nTo: <"+sender+">\r\n") {
		t.Errorf("internationalized sender: want the vacation reply only: %+v", subs)
	}
	if n := len(e.mailbox(t, store.SpecialInbox)); n != 1 {
		t.Errorf("not filed: inbox %d", n)
	}

	// An ASCII sender at an IDN domain is forwarded (and replied to).
	if err := e.SMTPSendUTF8("info@bücher.example", to, msg("Info <info@bücher.example>", "idn", "")); err != nil {
		t.Fatal(err)
	}
	subs = e.out.take()
	if len(subs) != 2 {
		t.Fatalf("IDN-domain sender: %+v", subs)
	}
	if n := len(e.mailbox(t, store.SpecialInbox)); n != 1 {
		t.Errorf("forward-only kept a copy of the ASCII sender's mail: inbox %d", n)
	}
}

// An alias that files a copy and forwards elsewhere: for an
// internationalized sender the copy is filed and the forward skipped (and
// reported), instead of the whole delivery failing on outbound's refusal.
func TestInternationalSenderAliasForward(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	deliver := func(from string) *delivery.Result {
		t.Helper()
		p, err := e.st.PrepareMessage(ctx, strings.NewReader(msg(from, "alias "+from, "")))
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		route := &delivery.Route{Rcpt: "team@example.test", Users: []int64{e.alice.ID}, External: []string{"ext@remote.example"},
			Kind: store.AddressAlias}
		res, err := e.App.Delivery.Deliver(ctx, delivery.Envelope{MailFrom: from, Routes: []*delivery.Route{route}, Source: "smtp"}, p)
		if err != nil {
			t.Fatalf("deliver from %s: %v", from, err)
		}
		return res
	}
	res := deliver("jörg@bücher.example")
	if len(res.Delivered) != 1 || len(res.Forwarded) != 0 || !slices.Equal(res.NotForwardedEAI, []string{"ext@remote.example"}) {
		t.Errorf("internationalized sender: %+v", res)
	}
	if subs := e.out.take(); len(subs) != 0 {
		t.Errorf("forwarded: %+v", subs)
	}
	res = deliver("bob@remote.example")
	if len(res.Forwarded) != 1 || len(res.NotForwardedEAI) != 0 || len(e.out.take()) != 1 {
		t.Errorf("ASCII sender: %+v", res)
	}
}
