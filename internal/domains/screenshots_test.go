package domains_test

import (
	"context"
	"html"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "uplancemail/internal/admin"
	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/dkimkeys"
	"uplancemail/internal/domains"
	"uplancemail/internal/store"
)

// TestScreenshots is a development aid, skipped unless UM_SHOTS_WEB (a built
// web/dist) and UM_SHOTS_OUT (a directory for PNGs) are set. It seeds a
// server, puts a proxy in front that adds the admin's session cookie, and
// lets headless Chrome photograph the domains and admin pages.
//
//	UM_SHOTS_WEB=... UM_SHOTS_OUT=... go test ./internal/domains -run Screenshots -v
func TestScreenshots(t *testing.T) {
	web, out := os.Getenv("UM_SHOTS_WEB"), os.Getenv("UM_SHOTS_OUT")
	if web == "" || out == "" {
		t.Skip("UM_SHOTS_WEB and UM_SHOTS_OUT not set")
	}
	chrome := os.Getenv("UM_SHOTS_CHROME")
	if chrome == "" {
		chrome = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	}
	fake := domains.NewFakeResolver()
	t.Cleanup(domains.SetResolver(fake))
	env := apptest.Start(t, apptest.WithConfig(func(c *config.Config) { c.WebDir = web }))
	ctx := context.Background()
	env.Domain("uplance.test")
	env.Admin("maria@uplance.test", pw)
	for i := range 6 {
		env.User("user"+strconv.Itoa(i)+"@uplance.test", pw)
	}
	c := env.Login("maria@uplance.test", pw)

	var d domainDTO
	c.Post("/api/domains", map[string]string{"name": "acme-studio.example"}, &d)
	fake.SetTXT(d.Name, d.VerifyToken, "v=spf1 a:mail.test ~all")
	c.Post(path(d.ID, "/verify"), nil, nil)
	dom, _ := env.App.Store.DomainByID(ctx, d.ID)
	dk, _ := dkimkeys.TXTRecord(dom.DKIMPrivateKey)
	fake.SetMX(d.Name, &net.MX{Host: "mail.test.", Pref: 10})
	fake.SetTXT(dom.DKIMSelector+"._domainkey."+d.Name, dk)
	fake.SetTXT("_dmarc."+d.Name, "v=DMARC1; p=none")
	fake.SetCNAME("autoconfig."+d.Name, "mail.test.")
	c.Post(path(d.ID, "/dns/check"), nil, nil)
	// A DKIM rotation with Ed25519, the RSA record already published.
	var rot struct {
		Keys []struct{ Host, Value, Algorithm string }
	}
	c.Post(path(d.ID, "/dkim/rotate"), map[string]bool{"ed25519": true}, &rot)
	for _, k := range rot.Keys {
		if k.Algorithm == "rsa" && k.Host != dom.DKIMSelector+"._domainkey."+d.Name {
			fake.SetTXT(k.Host, k.Value)
		}
	}
	c.Post(path(d.ID, "/dkim/verify"), nil, nil)
	c.Post(path(d.ID, "/mailboxes"), map[string]any{"localPart": "anna", "displayName": "Anna Schmidt", "password": pw}, nil)
	c.Post(path(d.ID, "/mailboxes"), map[string]any{"localPart": "jonas", "displayName": "Jonas Weber", "password": pw, "quotaBytes": 2 << 30}, nil)
	c.Post(path(d.ID, "/aliases"), map[string]any{"localPart": "hello", "targets": []string{"anna@acme-studio.example", "jonas@acme-studio.example"}}, nil)
	c.Post(path(d.ID, "/aliases"), map[string]any{"localPart": "billing", "targets": []string{"accounts@bookkeeper.example"}}, nil)
	c.Post(path(d.ID, "/aliases"), map[string]any{"localPart": "*", "targets": []string{"maria@uplance.test"}}, nil)
	var p domainDTO
	c.Post("/api/domains", map[string]string{"name": "bücher-laden.example"}, &p)
	_ = env.App.Store.AddReservedName(ctx, "postmaster", "RFC 2142")
	_ = env.App.Store.AddReservedName(ctx, "abuse", "RFC 2142")
	_, _ = env.App.Store.CreateDomain(ctx, store.CreateDomainParams{Name: "post.example", Kind: store.DomainPlatform, Verified: true})
	// Forwards kept at the upgrade, waiting for a review (forwardreview.go).
	c.Post(path(d.ID, "/aliases"), map[string]any{"localPart": "newsletter-subscriptions-and-press-inquiries",
		"targets": []string{"anna@acme-studio.example", "a-very-long-mailbox-name.for-forwarding@external-bookkeeping-provider.example"}}, nil)
	_ = env.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE domains_forward_approvals SET needs_review = 1`)
		return err
	})

	var cookie string
	u, _ := url.Parse(env.URL)
	for _, ck := range c.HTTP.Jar.Cookies(u) {
		cookie = ck.Name + "=" + ck.Value
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(u)
		pr.Out.Host = pr.In.Host
		pr.Out.Header.Set("Cookie", cookie)
	}}
	// Headless Chrome will not make its window narrower than ~500px, so phone
	// widths are rendered in a 390px iframe (the proxy drops the frame ban).
	proxy.ModifyResponse = func(r *http.Response) error {
		r.Header.Del("X-Frame-Options")
		r.Header.Del("Content-Security-Policy")
		return nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/__phone", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		width := "390"
		if r.URL.Query().Get("w") == "320" {
			width = "320"
		}
		_, _ = w.Write([]byte(`<!doctype html><body style="margin:0;background:#888"><iframe src="` +
			html.EscapeString(r.URL.Query().Get("u")) + `" style="width:` + width + `px;height:1400px;border:0;display:block"></iframe>`))
	})
	// An open event stream keeps headless Chrome's virtual time from ending.
	mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.Handle("/", proxy)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	pages := map[string]string{
		"domains":          "/domains",
		"domain-dns":       "/domains/" + strconv.FormatInt(d.ID, 10),
		"domain-mailboxes": "/domains/" + strconv.FormatInt(d.ID, 10) + "?tab=mailboxes",
		"domain-aliases":   "/domains/" + strconv.FormatInt(d.ID, 10) + "?tab=aliases",
		"domain-settings":  "/domains/" + strconv.FormatInt(d.ID, 10) + "?tab=settings",
		"domains-security": "/domains/security",
		"wizard-name":      "/domains/new",
		"wizard-verify":    "/domains/new?id=" + strconv.FormatInt(p.ID, 10),
		"admin":            "/admin",
		"admin-users":      "/admin/users",
		"admin-user":       "/admin/users/1",
		"admin-domains":    "/admin/domains",
		"admin-tiers":      "/admin/tiers",
		"admin-signup":     "/admin/signup",
		"admin-audit":      "/admin/audit",
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	profile := t.TempDir()
	for name, pth := range pages {
		if only := os.Getenv("UM_SHOTS_ONLY"); only != "" && !strings.Contains(","+only+",", ","+name+",") {
			continue
		}
		for _, size := range []struct{ tag, dim, url string }{
			{"", "1440,1000", srv.URL + pth},
			{"-390", "390,1400", srv.URL + "/__phone?u=" + url.QueryEscape(pth)},
			{"-320", "390,1400", srv.URL + "/__phone?w=320&u=" + url.QueryEscape(pth)},
		} {
			png := filepath.Join(out, name+size.tag+".png")
			// Its own profile: with the default one, a running Chrome takes the job over.
			cctx, cancel := context.WithTimeout(ctx, time.Minute)
			cmd := exec.CommandContext(cctx, chrome, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--virtual-time-budget=5000",
				"--user-data-dir="+profile, "--window-size="+size.dim, "--screenshot="+png, size.url)
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("%s: %v %s", name, err, b)
			}
			cancel()
		}
	}
	t.Logf("screenshots in %s", out)
}
