package rules

import (
	"bufio"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-message/textproto"

	"uplancemail/internal/delivery"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
)

// view builds a messageView without a staged file (header given).
func view(t *testing.T, head string, meta *mailmsg.Meta, size int64) *messageView {
	t.Helper()
	h, err := textproto.ReadHeader(bufio.NewReader(strings.NewReader(head + "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	return &messageView{p: &store.Prepared{Meta: meta, Size: size}, hdr: h, hdrSet: true}
}

func TestMatchCondition(t *testing.T) {
	meta := &mailmsg.Meta{
		Subject:        "Invoice #42 for November",
		From:           []mailmsg.Address{{Name: "Billing Team", Email: "billing@shop.example"}},
		To:             []mailmsg.Address{{Email: "alice@example.test"}},
		Cc:             []mailmsg.Address{{Name: "Bob", Email: "bob@example.test"}},
		Text:           "Please pay by Friday.",
		HasAttachments: true,
	}
	v := view(t, "X-Priority: 1\r\nList-Id: <news.shop.example>\r\nX-Encoded: =?utf-8?q?gr=C3=BC=C3=9Fe?=", meta, 2048)
	c := func(field, op, value string) store.FilterCondition {
		return store.FilterCondition{Field: field, Op: op, Value: value}
	}
	for _, tc := range []struct {
		cond store.FilterCondition
		want bool
	}{
		{c("from", "contains", "SHOP.example"), true},
		{c("from", "contains", "billing team"), true},
		{c("from", "is", "billing@shop.example"), true},
		{c("from", "is", "shop.example"), false},
		{c("from", "is_not", "billing@shop.example"), false},
		{c("from", "not_contains", "evil"), true},
		{c("from", "ends_with", "@shop.example"), true},
		{c("from", "matches", "*@*.example"), true},
		{c("from", "matches", "b?lling@shop.example"), true},
		{c("from", "matches", "*.org"), false},
		{c("to", "is", "bob@example.test"), true},
		{c("to", "contains", "carol"), false},
		{c("subject", "starts_with", "invoice"), true},
		{c("subject", "matches", "invoice #* for *"), true},
		{c("subject", "contains", "receipt"), false},
		{c("body", "contains", "friday"), true},
		{c("size", "gt", "1K"), true},
		{c("size", "gt", "2048"), false},
		{c("size", "lt", "1M"), true},
		{c("size", "gt", "lots"), false},
		{c("has_attachment", "is", "true"), true},
		{c("has_attachment", "is", "false"), false},
		{c("has_attachment", "is_not", "true"), false},
		{store.FilterCondition{Field: "header", Header: "list-id", Op: "contains", Value: "news.shop"}, true},
		{store.FilterCondition{Field: "header", Header: "X-Priority", Op: "is", Value: "1"}, true},
		{store.FilterCondition{Field: "header", Header: "X-Priority", Op: "lt", Value: "3"}, true},
		{store.FilterCondition{Field: "header", Header: "X-Encoded", Op: "is", Value: "GRÜSSE"}, false},
		{store.FilterCondition{Field: "header", Header: "X-Encoded", Op: "is", Value: "grüße"}, true},
		{store.FilterCondition{Field: "header", Header: "X-Missing", Op: "contains", Value: ""}, false},
		{store.FilterCondition{Field: "header", Header: "X-Missing", Op: "not_contains", Value: "x"}, true},
	} {
		if got := matchCondition(tc.cond, v); got != tc.want {
			t.Errorf("%+v: %v", tc.cond, got)
		}
	}

	yes, no := c("subject", "contains", "invoice"), c("subject", "contains", "nope")
	for _, tc := range []struct {
		all   bool
		conds []store.FilterCondition
		want  bool
	}{
		{true, []store.FilterCondition{yes, yes}, true},
		{true, []store.FilterCondition{yes, no}, false},
		{false, []store.FilterCondition{no, yes}, true},
		{false, []store.FilterCondition{no, no}, false},
		{true, nil, false},
	} {
		if got := matchFilter(&store.Filter{MatchAll: tc.all, Conditions: tc.conds}, v); got != tc.want {
			t.Errorf("all=%v %d conds: %v", tc.all, len(tc.conds), got)
		}
	}
	for in, want := range map[string]int64{"10": 10, "2k": 2048, "1MB": 1 << 20, " 3 G ": 3 << 30} {
		if n, ok := parseSize(in); !ok || n != want {
			t.Errorf("parseSize(%q) = %d %v", in, n, ok)
		}
	}
}

func TestVacationEligible(t *testing.T) {
	user := &store.User{ID: 1, Email: "alice@example.test", DisplayName: "Alice"}
	toAlice := &mailmsg.Meta{To: []mailmsg.Address{{Email: "Alice+work@example.test"}}, Subject: "Hi"}
	for _, tc := range []struct {
		name, from, head string
		meta             *mailmsg.Meta
		want             bool
	}{
		{"person", "bob@remote.example", "", toAlice, true},
		{"null sender", "", "", toAlice, false},
		{"noreply", "no-reply@shop.example", "", toAlice, false},
		{"noreply variant", "account-noreply@bank.example", "", toAlice, false},
		{"mailer daemon", "MAILER-DAEMON@remote.example", "", toAlice, false},
		{"list owner", "owner-news@lists.example", "", toAlice, false},
		{"list request", "news-request@lists.example", "", toAlice, false},
		{"auto-submitted", "bob@remote.example", "Auto-Submitted: auto-replied", toAlice, false},
		{"auto-submitted no", "bob@remote.example", "Auto-Submitted: no", toAlice, true},
		{"precedence bulk", "bob@remote.example", "Precedence: bulk", toAlice, false},
		{"list-id", "bob@remote.example", "List-Id: <x.lists.example>", toAlice, false},
		{"list-unsubscribe", "bob@remote.example", "List-Unsubscribe: <mailto:u@x>", toAlice, false},
		{"suppress", "bob@remote.example", "X-Auto-Response-Suppress: OOF, DR", toAlice, false},
		{"own address", "alice@example.test", "", toAlice, false},
		{"bcc only", "bob@remote.example", "", &mailmsg.Meta{To: []mailmsg.Address{{Email: "team@remote.example"}}}, false},
		{"cc", "bob@remote.example", "", &mailmsg.Meta{Cc: []mailmsg.Address{{Email: "alice@example.test"}}}, true},
		// Only authenticated senders whose envelope domain aligns with From.
		{"spf fail", "bob@remote.example", "spf=fail", toAlice, false},
		{"dmarc pass only", "bob@remote.example", "spf=softfail dmarc=pass", toAlice, true},
		{"unchecked", "bob@remote.example", "spf=", toAlice, false},
		{"misaligned From", "bob@remote.example", "from=ceo@victim.example", toAlice, false},
		{"aligned subdomain", "bob@mail.remote.example", "from=bob@remote.example", toAlice, true},
		{"two authors", "bob@remote.example", "from=bob@remote.example,x@remote.example", toAlice, false},
	} {
		// head is a header field, or test knobs: spf=, dmarc=, from=a,b
		auth := delivery.SenderAuth{SPF: "pass"}
		hdrFrom := []mailmsg.Address{{Email: tc.from}}
		head := tc.head
		if !strings.Contains(head, ":") {
			for _, f := range strings.Fields(head) {
				if v, ok := strings.CutPrefix(f, "spf="); ok {
					auth.SPF = v
				} else if v, ok := strings.CutPrefix(f, "dmarc="); ok {
					auth.DMARC = v
				} else if v, ok := strings.CutPrefix(f, "from="); ok {
					hdrFrom = nil
					for _, a := range strings.Split(v, ",") {
						hdrFrom = append(hdrFrom, mailmsg.Address{Email: a})
					}
				}
			}
			head = ""
		}
		meta := *tc.meta
		meta.From = hdrFrom
		in := delivery.RuleInput{User: user, Rcpt: "alice@example.test", MailFrom: tc.from, Message: &store.Prepared{Meta: &meta}, Auth: auth}
		if got := vacationEligible(in, view(t, head, &meta, 10)); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

func TestBuildVacationReply(t *testing.T) {
	in := delivery.RuleInput{User: &store.User{Email: "alice@example.test", DisplayName: "Älice"}, Rcpt: "alice+x@example.test",
		Message: &store.Prepared{Meta: &mailmsg.Meta{Subject: "Lunch?", MessageID: "abc@remote.example", References: []string{"r1@x"}}}}
	vac := &store.Vacation{BodyText: "I am away.\nBack Monday.", BodyHTML: "<p>I am away.</p>"}
	raw, err := buildVacationReply(in, vac, "bob@remote.example", "mail.test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{"From: =?utf-8?q?=C3=84lice?= <alice+x@example.test>\r\n", "To: <bob@remote.example>\r\n",
		"Subject: Auto: Lunch?\r\n", "In-Reply-To: <abc@remote.example>\r\n", "References: <r1@x>\r\n <abc@remote.example>\r\n",
		"Auto-Submitted: auto-replied (vacation)\r\n", "multipart/alternative", "Back Monday.", "<p>I am away.</p>"} {
		if !strings.Contains(s, want) {
			t.Errorf("reply lacks %q:\n%s", want, s)
		}
	}
	meta := mailmsg.ParseMeta(strings.NewReader(s))
	if meta.Subject != "Auto: Lunch?" || len(meta.To) != 1 || meta.InReplyTo != "abc@remote.example" {
		t.Errorf("reply does not parse: %+v", meta)
	}
}
