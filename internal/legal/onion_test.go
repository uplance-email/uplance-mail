package legal_test

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/apptest"
	"uplancemail/internal/legal"
)

// Over the onion service the operator's identity is never served, even when
// it is stored; clearnet answers stay as they were.
func TestOnionHidesOperator(t *testing.T) {
	f := setup(t, apptest.WithEnv("UPLANCEMAIL_ONION_ADDR", "127.0.0.1:0"))
	var stored legal.DTO
	if st := f.admin.Put("/api/admin/legal", full(), &stored); st != http.StatusOK || !stored.Configured {
		t.Fatalf("admin PUT: %d %+v", st, stored)
	}

	var pub legal.DTO
	if st := f.anon.Get("/api/legal", &pub); st != http.StatusOK || pub.Operator != stored.Operator || !pub.Configured || pub.Onion {
		t.Fatalf("clearnet read %d: %+v", st, pub)
	}
	// No public URL in the test config: the hostname's https origin.
	clearnet := pub.ClearnetURL
	if clearnet != "https://"+f.env.Cfg.Hostname {
		t.Fatalf("clearnetUrl %q", clearnet)
	}

	check := func(name string, d legal.DTO) {
		t.Helper()
		if d.Operator != (legal.Operator{}) || d.Configured || d.UpdatedAt != nil {
			t.Errorf("%s: operator data served over Tor: %+v", name, d)
		}
		if !d.Onion || d.ClearnetURL != clearnet || clearnet == "" {
			t.Errorf("%s: onion %v clearnetUrl %q, want true %q", name, d.Onion, d.ClearnetURL, clearnet)
		}
	}
	// By Host header (.onion, with a port).
	onion := f.env.Client()
	onion.Host = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefab.onion:80"
	var d legal.DTO
	if st := onion.Get("/api/legal", &d); st != http.StatusOK {
		t.Fatalf("onion GET: %d", st)
	}
	check("host header", d)

	// The admin form over Tor: empty too, and saving it is refused (it
	// would otherwise wipe the stored data).
	f.admin.Host = onion.Host
	var adm legal.DTO
	if st := f.admin.Get("/api/admin/legal", &adm); st != http.StatusOK {
		t.Fatalf("admin onion GET: %d", st)
	}
	check("admin", adm)
	var errOut apptest.APIError
	if st := f.admin.Do(http.MethodPut, "/api/admin/legal", legal.Operator{}, nil, &errOut); st != http.StatusForbidden || errOut.Error.Code != "onion_not_supported" {
		t.Fatalf("admin onion PUT = %d %s", st, errOut.Error.Code)
	}

	// Through the onion listener itself, whatever the Host header says.
	c, err := net.DialTimeout("tcp", f.env.App.Addr(app.ListenOnion), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	req := "PROXY TCP6 fc00:dead:beef:4dad::2a ::1 4711 80\r\nGET /api/legal HTTP/1.1\r\nHost: mail.uplance.test\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var lst legal.DTO
	if err := json.NewDecoder(resp.Body).Decode(&lst); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("listener GET: %d %v", resp.StatusCode, err)
	}
	check("listener", lst)
}
