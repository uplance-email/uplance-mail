package e2e_test

// The administrator's delivery log never ties a hide-my-email alias to its
// owner (docs/ARCHITECTURE.md 5b): a delivery to an alias is logged without
// the user id and mailbox, a message sent from one without the user id.

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/submit"
)

func TestDeliveryLogKeepsAliasOwnerOut(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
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
	// inbound: a message to the alias, one to the account address
	for _, to := range []string{alias, "vic@uplance.test"} {
		if err := env.SMTPSend("someone@remote.test", []string{to},
			"From: someone@remote.test\r\nTo: "+to+"\r\nSubject: hi\r\n\r\nhello\r\n"); err != nil {
			t.Fatal(err)
		}
	}
	// outbound: a message sent from the alias
	prep, err := env.App.Store.PrepareMessage(ctx, strings.NewReader("From: "+alias+"\r\nTo: x@remote.test\r\nSubject: out\r\n"+
		"Message-ID: <out-alias@uplance.test>\r\nDate: Tue, 24 Nov 2026 10:00:00 +0000\r\n\r\nhi\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	defer prep.Close()
	if _, err := env.App.Outbound.Submit(ctx, submit.Submission{Kind: submit.KindUser, UserID: vic.ID, MailFrom: alias,
		Rcpts: []string{"x@remote.test"}, Message: prep, Source: "test"}); err != nil {
		t.Fatal(err)
	}

	ac := env.Login("root@uplance.test", "admin password 1")
	owner := strconv.FormatInt(vic.ID, 10)
	var in, plain, out bool
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline) && !(in && plain && out); time.Sleep(200 * time.Millisecond) {
		var list struct {
			Items []map[string]any `json:"items"`
		}
		ac.Get("/api/admin/logs/delivery", &list)
		for _, row := range list.Items {
			id := strconv.FormatInt(int64(row["id"].(float64)), 10)
			var d map[string]any
			ac.Get("/api/admin/logs/delivery/"+id, &d)
			raw, _ := json.Marshal(d)
			switch {
			case row["direction"] == "in" && row["status"] != "rejected":
				entry := d["entry"].(map[string]any)
				detail, _ := entry["detail"].(map[string]any)
				dels, _ := detail["deliveries"].([]any)
				for _, x := range dels {
					m := x.(map[string]any)
					if strings.EqualFold(m["rcpt"].(string), alias) {
						if _, ok := m["userId"]; ok || strings.Contains(string(raw), `"userId":`+owner) {
							t.Fatalf("inbound delivery to the alias names its owner: %s", raw)
						}
						if _, ok := m["mailbox"]; ok {
							t.Fatalf("inbound delivery to the alias names the mailbox: %s", raw)
						}
						in = true
					} else {
						if m["userId"] != float64(vic.ID) || m["mailbox"] != "INBOX" {
							t.Fatalf("a delivery to the account address keeps its user id and mailbox: %s", raw)
						}
						plain = true
					}
				}
			case row["direction"] == "out" && strings.EqualFold(row["mailFrom"].(string), alias):
				if row["userId"] != float64(0) || strings.Contains(string(raw), `"userId":`+owner) {
					t.Fatalf("a message from the alias names its owner: %s", raw)
				}
				out = true
			}
		}
	}
	if !in || !plain || !out {
		t.Fatalf("log rows not found: alias %v, account %v, outbound %v", in, plain, out)
	}
}
