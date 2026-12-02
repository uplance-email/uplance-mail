package e2e_test

// The admin views never tie a hide-my-email alias to its owner
// (docs/ARCHITECTURE.md 5b): the outbound queue, its ?userId= filter, the
// delivery log of a transaction that lists an alias next to a guessed owner,
// and the per-user daily counters. Regression tests for audit v5.

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/submit"
)

func newAlias(t *testing.T, c *apptest.Client) string {
	t.Helper()
	var al map[string]any
	var e apptest.APIError
	if code := c.Do("POST", "/api/aliases", map[string]any{"label": "shop"}, &al, &e); code/100 != 2 {
		t.Fatalf("create alias: %d %+v", code, e)
	}
	alias, _ := al["email"].(string)
	if alias == "" {
		t.Fatalf("no alias: %v", al)
	}
	return alias
}

func submitAs(t *testing.T, env *apptest.Env, userID int64, mailFrom, headerFrom, msgID string) {
	t.Helper()
	ctx := context.Background()
	prep, err := env.App.Store.PrepareMessage(ctx, strings.NewReader("From: "+headerFrom+"\r\nTo: shop@remote.test\r\nSubject: order\r\n"+
		"Message-ID: <"+msgID+">\r\nDate: Tue, 24 Nov 2026 10:00:00 +0000\r\n\r\nhi\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	defer prep.Close()
	if _, err := env.App.Outbound.Submit(ctx, submit.Submission{Kind: submit.KindUser, UserID: userID, MailFrom: mailFrom,
		Rcpts: []string{"shop@remote.test"}, Message: prep, Source: "test"}); err != nil {
		t.Fatal(err)
	}
}

func TestAdminQueueKeepsAliasOwnerOut(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("uplance.test")
	vic := env.User("vic@uplance.test", "victim password 1")
	env.Admin("root@uplance.test", "admin password 1")
	alias := newAlias(t, env.Login("vic@uplance.test", "victim password 1"))
	tagged := strings.Replace(alias, "@", "+news@", 1)

	submitAs(t, env, vic.ID, alias, alias, "q-env@uplance.test")               // envelope and header From
	submitAs(t, env, vic.ID, "vic@uplance.test", tagged, "q-hdr@uplance.test") // header From only, +tag
	submitAs(t, env, vic.ID, "vic@uplance.test", "vic@uplance.test", "q-plain@uplance.test")

	ac := env.Login("root@uplance.test", "admin password 1")
	type row struct {
		ID         int64  `json:"id"`
		UserID     int64  `json:"userId"`
		MailFrom   string `json:"mailFrom"`
		HeaderFrom string `json:"headerFrom"`
	}
	var page struct {
		Items []row `json:"items"`
	}
	ac.Get("/api/admin/outbound/queue", &page)
	if len(page.Items) != 3 {
		t.Fatalf("queue rows: %+v", page.Items)
	}
	for _, r := range page.Items {
		plain := r.MailFrom == "vic@uplance.test" && r.HeaderFrom == "vic@uplance.test"
		if plain && r.UserID != vic.ID {
			t.Fatalf("an ordinary message lost its user id: %+v", r)
		}
		if !plain && r.UserID != 0 {
			t.Fatalf("a message from the alias names its owner: %+v", r)
		}
		var d map[string]any
		ac.Get("/api/admin/outbound/queue/"+strconv.FormatInt(r.ID, 10), &d)
		raw, _ := json.Marshal(d)
		if !plain && strings.Contains(string(raw), fmt.Sprintf(`"userId":%d`, vic.ID)) {
			t.Fatalf("the detail of a message from the alias names its owner: %s", raw)
		}
	}
	var filtered struct {
		Items []row `json:"items"`
	}
	ac.Get("/api/admin/outbound/queue?userId="+strconv.FormatInt(vic.ID, 10), &filtered)
	if len(filtered.Items) != 1 || filtered.Items[0].MailFrom != "vic@uplance.test" || filtered.Items[0].HeaderFrom != "vic@uplance.test" {
		t.Fatalf("?userId= must list the ordinary message only: %+v", filtered.Items)
	}
}

// One SMTP transaction to [alias, candidate] must log the same shape whether
// or not the candidate owns the alias, and the candidate's received counter
// must move the same way.
func TestDeliveryLogAliasPairingIsUniform(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("uplance.test")
	vic := env.User("vic@uplance.test", "victim password 1")
	bob := env.User("bob@uplance.test", "bob password 11")
	env.Admin("root@uplance.test", "admin password 1")
	alias := newAlias(t, env.Login("vic@uplance.test", "victim password 1"))

	for _, cand := range []string{"bob@uplance.test", "vic@uplance.test"} {
		if err := env.SMTPSend("probe@remote.test", []string{alias, cand}, "From: probe@remote.test\r\nTo: x\r\nSubject: "+cand+"\r\n\r\nhello\r\n"); err != nil {
			t.Fatal(err)
		}
	}
	if err := env.SMTPSend("probe@remote.test", []string{alias}, "From: probe@remote.test\r\nTo: x\r\nSubject: alone\r\n\r\nhello\r\n"); err != nil {
		t.Fatal(err)
	}
	// An ordinary message from vic (counted) and one from the alias (not).
	submitAs(t, env, vic.ID, "vic@uplance.test", "vic@uplance.test", "c-plain@uplance.test")
	submitAs(t, env, vic.ID, alias, alias, "c-alias@uplance.test")

	ac := env.Login("root@uplance.test", "admin password 1")
	var shapes []string
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		var list struct {
			Items []map[string]any `json:"items"`
		}
		ac.Get("/api/admin/logs/delivery?direction=in", &list)
		shapes = shapes[:0]
		for _, it := range list.Items {
			var d struct {
				Entry struct {
					Rcpts  []string       `json:"rcpts"`
					Status string         `json:"status"`
					Detail map[string]any `json:"detail"`
				} `json:"entry"`
			}
			ac.Get("/api/admin/logs/delivery/"+strconv.FormatInt(int64(it["id"].(float64)), 10), &d)
			if len(d.Entry.Rcpts) != 2 {
				continue
			}
			dels, _ := d.Entry.Detail["deliveries"].([]any)
			var keys []string
			for _, x := range dels {
				m := x.(map[string]any)
				var k []string
				for key := range m {
					k = append(k, key)
				}
				slices.Sort(k)
				keys = append(keys, strings.Join(k, ","))
			}
			if _, ok := d.Entry.Detail["overQuota"]; ok {
				t.Fatalf("over-quota list in an alias transaction: %+v", d.Entry)
			}
			shapes = append(shapes, fmt.Sprintf("%s|%d|%s", d.Entry.Status, len(dels), strings.Join(keys, ";")))
		}
		if len(shapes) == 2 {
			break
		}
	}
	if len(shapes) != 2 {
		t.Fatalf("log rows not found: %v", shapes)
	}
	if shapes[0] != shapes[1] || shapes[0] != "delivered|2|rcpt,status;rcpt,status" {
		t.Fatalf("the two probes differ or carry more than the status: %v", shapes)
	}

	// Counters: each candidate received one message (its probe), the alias
	// alone moved nobody; vic sent one (the alias send is not counted).
	totals := func(id int64) (rcv, sent int) {
		var st struct {
			Days []struct {
				Received int `json:"received"`
				Sent     int `json:"sent"`
			} `json:"days"`
		}
		ac.Get("/api/admin/logs/users/"+strconv.FormatInt(id, 10)+"/stats?days=2", &st)
		for _, d := range st.Days {
			rcv, sent = rcv+d.Received, sent+d.Sent
		}
		return
	}
	var vr, vs, br int
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		vr, vs = totals(vic.ID)
		br, _ = totals(bob.ID)
		if vr == 1 && vs == 1 && br == 1 {
			// Settle: a late flush must not add the alias traffic.
			time.Sleep(1500 * time.Millisecond)
			vr, vs = totals(vic.ID)
			br, _ = totals(bob.ID)
			break
		}
	}
	if vr != 1 || vs != 1 || br != 1 {
		t.Fatalf("counters: vic received %d sent %d, bob received %d; want 1, 1, 1", vr, vs, br)
	}
}
