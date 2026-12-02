package e2e_test

// SMTP submission with the account as envelope sender and a hide-my-email
// alias as header From: the envelope becomes the alias, so the admin queue
// and the recipient's Return-Path show the alias only (docs/ARCHITECTURE.md
// 5b).

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"uplancemail/internal/apptest"
)

func TestSubmissionAliasFromRewritesEnvelope(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("uplance.test")
	vic := env.User("vic@uplance.test", "victim password 1")
	env.Admin("root@uplance.test", "admin password 1")
	vc := env.Login("vic@uplance.test", "victim password 1")
	var al map[string]any
	var e apptest.APIError
	if code := vc.Do("POST", "/api/aliases", map[string]any{"label": "shop"}, &al, &e); code/100 != 2 {
		t.Fatalf("create alias: %d %+v", code, e)
	}
	alias, _ := al["email"].(string)
	if alias == "" {
		t.Fatalf("no alias: %v", al)
	}

	c, err := smtp.DialStartTLS(env.App.Addr("submission"), env.TLSClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	pw, _, err := env.App.Auth.CreateAppPassword(context.Background(), vic.ID, "phone")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Auth(sasl.NewPlainClient("", "vic@uplance.test", pw)); err != nil {
		t.Fatal(err)
	}
	msg := "From: " + alias + "\r\nTo: shop@remote.test\r\nSubject: order\r\nMessage-ID: <q1@uplance.test>\r\n" +
		"Date: Tue, 24 Nov 2026 10:00:00 +0000\r\n\r\nhi\r\n"
	if err := c.SendMail("vic@uplance.test", []string{"shop@remote.test"}, strings.NewReader(msg)); err != nil {
		t.Fatalf("send from alias: %v", err)
	}
	// The alias next to the account in one From is refused.
	mixed := strings.Replace(msg, "From: "+alias, "From: "+alias+", vic@uplance.test", 1)
	if err := c.SendMail("vic@uplance.test", []string{"shop@remote.test"}, strings.NewReader(mixed)); err == nil {
		t.Error("alias and account in one From accepted")
	}

	ac := env.Login("root@uplance.test", "admin password 1")
	var page struct{ Items []map[string]any }
	deadline := time.Now().Add(5 * time.Second)
	for len(page.Items) == 0 && time.Now().Before(deadline) {
		ac.Get("/api/admin/outbound/queue", &page)
		if len(page.Items) == 0 {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if len(page.Items) != 1 {
		t.Fatalf("queue: %+v", page.Items)
	}
	m := page.Items[0]
	if m["mailFrom"] != alias || m["headerFrom"] != alias || m["userId"] != float64(0) {
		t.Errorf("queue row pairs the alias with the account: %+v", m)
	}
	if strings.Contains(fmt.Sprint(m), "vic@uplance.test") {
		t.Errorf("queue row names the account: %+v", m)
	}
	var mine struct{ Items []map[string]any }
	ac.Get(fmt.Sprintf("/api/admin/outbound/queue?userId=%d", vic.ID), &mine)
	if len(mine.Items) != 0 {
		t.Errorf("?userId= lists the alias's mail: %+v", mine.Items)
	}
}
