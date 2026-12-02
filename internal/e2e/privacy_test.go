package e2e_test

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"uplancemail/internal/accountnum"
	"uplancemail/internal/apptest"
	"uplancemail/internal/httpapi"
)

// ipColumn matches column names that would hold an IP address.
var ipColumn = regexp.MustCompile(`(^|_)(ip|ips|ipaddr|ip_address|ipv4|ipv6|client_key)($|_)|remote_?addr|client_?addr|peer_?addr`)

// ipColumnAllowed are columns that hold addresses on purpose, none of them
// a user's or a client's: DMARC aggregate reports list the mail servers that
// sent mail in a domain's name, as reported by the receiving providers.
var ipColumnAllowed = map[string]string{
	"dmarcreports_records.source_ip": "mail servers named in DMARC aggregate reports",
	"dmarcreports_rdns.ip":           "reverse DNS cache for those report addresses",
}

// No table of the complete schema (core and every feature) has a column for
// client IP addresses, and the tables that used to hold them are gone.
func TestNoIPAddressColumns(t *testing.T) {
	env := apptest.Start(t)
	db := env.App.Store.Reader()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	rows.Close()
	if len(tables) < 30 {
		t.Fatalf("only %d tables: is every module linked?", len(tables))
	}
	scanned := 0
	for _, table := range tables {
		switch table {
		case "auth_known_clients", "inbound_greylist":
			t.Errorf("table %s still exists", table)
		}
		cols, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
		if err != nil {
			t.Fatal(err)
		}
		for cols.Next() {
			var col string
			if err := cols.Scan(&col); err != nil {
				t.Fatal(err)
			}
			scanned++
			key := table + "." + col
			if ipColumn.MatchString(strings.ToLower(col)) && ipColumnAllowed[key] == "" {
				t.Errorf("column %s looks like it stores IP addresses", key)
			}
		}
		cols.Close()
	}
	if scanned < 200 {
		t.Fatalf("only %d columns scanned", scanned)
	}
	for key := range ipColumnAllowed {
		table, col, _ := strings.Cut(key, ".")
		var n int
		db.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`, table, col).Scan(&n)
		if n == 0 {
			t.Errorf("allowed column %s no longer exists: drop it from the list", key)
		}
	}
	// Nothing in the persistent rate-limit buckets either.
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM rate_limit_events WHERE bucket LIKE 'auth:%' OR bucket LIKE 'accounts:%' OR bucket LIKE '%srsip%'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("persistent login/client buckets: %d %v", n, err)
	}
}

// Mail sent through authenticated submission and through the web app gets
// a trace field without the client's address, host name or HELO.
func TestSubmittedMailHasNoClientAddress(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	a := env.User("alice@example.test", password)
	env.User("bob@example.test", password)
	if err := env.App.Store.SetUserSetting(context.Background(), a.ID, "web.undoSendSeconds", "0"); err != nil {
		t.Fatal(err)
	}
	const helo = "alices-laptop.home.example"

	// SMTP submission (587, STARTTLS + AUTH).
	c, err := smtp.DialStartTLS(env.App.Addr("submission"), env.TLSClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Hello(helo); err != nil {
		t.Fatal(err)
	}
	if err := c.Auth(sasl.NewPlainClient("", "alice@example.test", password)); err != nil {
		t.Fatal(err)
	}
	msg := "From: alice@example.test\r\nTo: bob@example.test\r\nSubject: via submission\r\n" +
		"Message-ID: <via-submission@example.test>\r\nDate: Tue, 24 Nov 2026 10:00:00 +0000\r\n\r\nhello\r\n"
	if err := c.SendMail("alice@example.test", []string{"bob@example.test"}, strings.NewReader(msg)); err != nil {
		t.Fatal(err)
	}

	// Web app.
	alice := env.Login("alice@example.test", password)
	var sent struct{ QueueID int64 }
	if st := alice.Post("/api/send", map[string]any{"to": []map[string]string{{"email": "bob@example.test"}}, "subject": "via web", "text": "hi"}, &sent); st != http.StatusOK && st != http.StatusAccepted { // 202: undo send
		t.Fatalf("send: %d", st)
	}

	bob := env.Login("bob@example.test", password)
	field := regexp.MustCompile(`(?m)^Received:.*(\r?\n[ \t].*)*`)
	for _, subject := range []string{"via submission", "via web"} {
		head := waitHeader(t, env, bob, subject)
		received := field.FindAllString(head, -1)
		if len(received) == 0 {
			t.Fatalf("%s: no Received field:\n%s", subject, head)
		}
		for _, r := range received {
			if strings.Contains(r, "from ") {
				t.Errorf("%s: trace field with a from clause: %q", subject, r)
			}
		}
		for _, bad := range []string{"127.0.0.1", "::1", helo} {
			if strings.Contains(head, bad) {
				t.Errorf("%s: header names the client (%q):\n%s", subject, bad, head)
			}
		}
		if subject == "via submission" && !strings.Contains(head, "with ESMTPSA") {
			t.Errorf("submission trace field missing:\n%s", head)
		}
	}
}

// waitHeader waits for a message with the subject in the user's inbox and
// returns its header block.
func waitHeader(t *testing.T, env *apptest.Env, c *apptest.Client, subject string) string {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var page messagePage
		c.Get("/api/messages?mailbox=inbox", &page)
		for _, m := range page.Items {
			if m.Subject == subject {
				resp, err := c.HTTP.Get(env.URL + "/api/messages/" + itoa(m.ID) + "/raw")
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				head, _, _ := strings.Cut(string(raw), "\r\n\r\n")
				return head
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no message %q", subject)
	return ""
}

// Administrators find users by account number and switch the email sign-in
// off; mail apps keep using the address.
func TestAdminAccountNumbers(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	alice := env.User("alice@example.test", password)
	env.Admin("root@example.test", password)
	root := env.Login("root@example.test", password)

	type page struct {
		Items []struct {
			ID                     int64  `json:"id"`
			AccountNumber          string `json:"accountNumber"`
			AccountNumberConfirmed bool   `json:"accountNumberConfirmed"`
		} `json:"items"`
	}
	for _, q := range []string{alice.AccountNumber, strings.ToLower(accountnum.Format(alice.AccountNumber)), alice.AccountNumber[:6]} {
		var p page
		root.Get("/api/admin/users?q="+urlQuery(q), &p)
		if len(p.Items) != 1 || p.Items[0].ID != alice.ID || p.Items[0].AccountNumber != alice.AccountNumber {
			t.Fatalf("search %q: %+v", q, p)
		}
	}

	var set struct {
		WebEmailLogin      bool
		Users              int
		UnconfirmedNumbers int
	}
	if root.Get("/api/admin/settings", &set); !set.WebEmailLogin || set.Users != 2 || set.UnconfirmedNumbers != 2 {
		t.Fatalf("settings = %+v", set)
	}
	if st := root.Put("/api/admin/settings", map[string]bool{"webEmailLogin": false}, &set); st != http.StatusOK || set.WebEmailLogin {
		t.Fatalf("switch off: %d %+v", st, set)
	}
	anon := env.Client()
	var ae apptest.APIError
	if st := anon.Do(http.MethodPost, "/api/auth/login", map[string]string{"login": "alice@example.test", "password": password}, nil, &ae); st != http.StatusBadRequest ||
		ae.Error.Code != "email_login_disabled" {
		t.Fatalf("email sign-in while off: %d %+v", st, ae)
	}
	var sess httpapi.SessionDTO
	if st := anon.Post("/api/auth/login", map[string]string{"login": alice.AccountNumber, "password": password}, &sess); st != http.StatusOK {
		t.Fatalf("number sign-in: %d", st)
	}
	if _, err := env.App.Auth.AuthenticateProtocol(context.Background(), "imap", "alice@example.test", password, "192.0.2.1"); err != nil {
		t.Fatalf("IMAP with the address while web email sign-in is off: %v", err)
	}
}

func urlQuery(s string) string {
	return strings.NewReplacer(" ", "%20", "@", "%40").Replace(s)
}
