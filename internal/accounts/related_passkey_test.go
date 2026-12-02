package accounts_test

import (
	"net/http"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
)

// hostOld2 is a second former web host (as mail.casacloner.com next to
// mail.uplance.cloud).
const hostOld2 = "old2.test"

// The web app moved from hostMain and hostOld2 (the old addresses, now only
// redirecting page loads) to hostAlt (the public URL). Passkeys made on an
// old host keep working on the new one through Related Origin Requests;
// nothing else does.
func TestRelatedOriginPasskeys(t *testing.T) {
	env, _ := start(t, apptest.WithEnv("UPLANCEMAIL_AUTH_WEB_HOSTS", hostMain+", "+hostAlt),
		apptest.WithConfig(func(cfg *config.Config) {
			cfg.PublicURL = "http://" + hostAlt
			cfg.WebRedirectFrom = hostMain + "," + hostOld2 // hostOld2 becomes a relying party through this list alone
		}))
	newClock(env)
	env.User(tfaUser, pw)

	// Passkeys are made on the old addresses before the move: no redirect
	// list yet (the handler reads it per request; the relying parties are
	// already configured).
	redirects := env.App.Cfg.WebRedirectFrom
	env.App.Cfg.WebRedirectFrom = ""
	old := signIn(t, env, hostMain, tfaUser, pw)
	pk, _ := registerPasskey(t, old, "Laptop", old.reauth(pw, ""))
	const bob = "bob@uplance.test"
	env.User(bob, pw)
	old2 := signIn(t, env, hostOld2, bob, pw)
	pk2, _ := registerPasskey(t, old2, "Tablet", old2.reauth(pw, ""))
	env.App.Cfg.WebRedirectFrom = redirects

	// After the move no new passkey is made on an old address (a ?legacy=1
	// sign-in there stays possible): only on the public host.
	for _, w := range []*web{old, old2} {
		for _, path := range []string{"/api/account/2fa/passkeys/begin", "/api/account/2fa/passkeys/finish"} {
			if status, e := w.post(path, map[string]string{"reauthToken": "x", "name": "New", "token": "x"}, nil); status != http.StatusBadRequest ||
				e.Error.Code != "passkey_register_public_host" {
				t.Fatalf("%s on %s: %d %+v", path, w.host, status, e)
			}
		}
	}

	// The old host vouches for the new origin, and only the old host.
	var rel struct{ Origins []string }
	if status, _ := old.get("/.well-known/webauthn", &rel); status != http.StatusOK || len(rel.Origins) != 1 || rel.Origins[0] != "https://"+hostAlt {
		t.Fatalf("/.well-known/webauthn on the old host: %d %+v", status, rel)
	}
	rel.Origins = nil
	if status, _ := old.on(hostOld2).get("/.well-known/webauthn", &rel); status != http.StatusOK || len(rel.Origins) != 1 || rel.Origins[0] != "https://"+hostAlt {
		t.Fatalf("/.well-known/webauthn on the second old host: %d %+v", status, rel)
	}
	for _, h := range []string{hostAlt, "sub." + hostMain} {
		if status, _ := old.on(h).get("/.well-known/webauthn", nil); status != http.StatusNotFound {
			t.Fatalf("/.well-known/webauthn on %s: %d", h, status)
		}
	}
	var methods struct {
		Passkeys       bool
		LegacyPasskeys []string
		LegacyOrigin   string
	}
	if _, _ = old.on(hostAlt).get("/api/auth/methods", &methods); !methods.Passkeys || len(methods.LegacyPasskeys) != 2 ||
		methods.LegacyPasskeys[0] != hostMain || methods.LegacyPasskeys[1] != hostOld2 || methods.LegacyOrigin != "https://"+hostMain {
		t.Fatalf("methods on the new host: %+v", methods)
	}
	for _, h := range []string{hostMain, hostOld2} {
		methods.Passkeys, methods.LegacyPasskeys = false, nil
		if _, _ = old.on(h).get("/api/auth/methods", &methods); !methods.Passkeys || len(methods.LegacyPasskeys) != 0 {
			t.Fatalf("methods on the old host %s: %+v", h, methods)
		}
	}

	// --- second step on the new host with the old passkey
	b := newWeb(t, env, hostAlt)
	r, _, _ := b.password(tfaUser, pw)
	if len(r.Methods) == 0 || r.Methods[0] != "passkey" || len(r.PasskeyHosts) != 0 ||
		len(r.LegacyPasskeyHosts) != 1 || r.LegacyPasskeyHosts[0] != hostMain {
		t.Fatalf("methods on the new host: %v (passkey hosts %v, legacy %v)", r.Methods, r.PasskeyHosts, r.LegacyPasskeyHosts)
	}
	var req requestOptions
	if status, e := b.post("/api/auth/mfa/passkey/begin", map[string]string{"mfaToken": r.MFAToken}, fresh(&req)); status != http.StatusOK {
		t.Fatalf("mfa passkey begin: %d %+v", status, e)
	}
	if req.PublicKey.RPID != hostMain {
		t.Fatalf("relying party on the new host: %q, want the old one", req.PublicKey.RPID)
	}
	// Signed for another origin (phishing page) or a subdomain of either
	// host it is refused: the relying party lists exactly one origin.
	for i, origin := range []string{"http://evil.test", "https://sub." + hostAlt, "https://sub." + hostMain, "https://" + hostMain} {
		if i > 0 {
			if status, e := b.post("/api/auth/mfa/passkey/begin", map[string]string{"mfaToken": r.MFAToken}, fresh(&req)); status != http.StatusOK {
				t.Fatalf("begin again: %d %+v", status, e)
			}
		}
		if status, _ := b.finish("/api/auth/mfa/passkey/finish", map[string]any{"mfaToken": r.MFAToken, "credential": pk.get(req, origin)}); status != http.StatusUnauthorized || b.signedIn() {
			t.Fatalf("assertion from origin %s: %d", origin, status)
		}
	}
	// ... with the new host's origin it signs in.
	if status, e := b.post("/api/auth/mfa/passkey/begin", map[string]string{"mfaToken": r.MFAToken}, fresh(&req)); status != http.StatusOK {
		t.Fatalf("second begin: %d %+v", status, e)
	}
	if status, e := b.finish("/api/auth/mfa/passkey/finish", map[string]any{"mfaToken": r.MFAToken, "credential": pk.get(req, b.origin())}); status != http.StatusOK || !b.signedIn() {
		t.Fatalf("old passkey on the new host: %d %+v", status, e)
	}
	var st struct {
		Passkeys []struct {
			Host       string `json:"host"`
			UsableHere bool   `json:"usableHere"`
			Legacy     bool   `json:"legacy"`
		} `json:"passkeys"`
	}
	if _, _ = b.get("/api/account/2fa", &st); len(st.Passkeys) != 1 || !st.Passkeys[0].UsableHere || !st.Passkeys[0].Legacy || st.Passkeys[0].Host != hostMain {
		t.Fatalf("status on the new host: %+v", st)
	}

	// --- passkey-first sign-in: own relying party by default, the old one on request
	p := newWeb(t, env, hostAlt)
	if status, e := p.post("/api/auth/passkey/begin", nil, fresh(&req)); status != http.StatusOK || req.PublicKey.RPID != hostAlt {
		t.Fatalf("passkey begin (own): %d %+v %q", status, e, req.PublicKey.RPID)
	}
	if status, _ := p.finish("/api/auth/passkey/finish", map[string]any{"token": req.Token, "credential": pk.get(req, p.origin())}); status != http.StatusUnauthorized || p.signedIn() {
		t.Fatalf("old passkey answered the new host's own ceremony: %d", status)
	}
	if status, e := p.post("/api/auth/passkey/begin", map[string]string{"rpId": "evil.test"}, nil); status != http.StatusBadRequest || e.Error.Code != "passkeys_unavailable" {
		t.Fatalf("foreign relying party: %d %+v", status, e)
	}
	if status, e := p.post("/api/auth/passkey/begin", map[string]string{"rpId": hostMain}, fresh(&req)); status != http.StatusOK || req.PublicKey.RPID != hostMain {
		t.Fatalf("passkey begin (old): %d %+v", status, e)
	}
	if status, e := p.finish("/api/auth/passkey/finish", map[string]any{"token": req.Token, "credential": pk.get(req, p.origin())}); status != http.StatusOK || !p.signedIn() {
		t.Fatalf("usernameless sign-in with the old passkey: %d %+v", status, e)
	}

	// The relation is one way: the old host does not take the new host's passkeys.
	if status, e := newWeb(t, env, hostMain).post("/api/auth/passkey/begin", map[string]string{"rpId": hostAlt}, nil); status != http.StatusBadRequest || e.Error.Code != "passkeys_unavailable" {
		t.Fatalf("new relying party on the old host: %d %+v", status, e)
	}
	// A change confirmed with the old passkey on the new host (reauth), and
	// new passkeys are made for the address in the address bar.
	if status, e := b.post("/api/account/2fa/reauth/passkey", nil, fresh(&req)); status != http.StatusOK || req.PublicKey.RPID != hostMain {
		t.Fatalf("reauth passkey begin: %d %+v %q", status, e, req.PublicKey.RPID)
	}
	var ra struct{ ReauthToken string }
	if status, e := b.post("/api/account/2fa/reauth", map[string]any{"password": pw, "passkeyToken": req.Token, "credential": pk.get(req, b.origin())}, &ra); status != http.StatusOK || ra.ReauthToken == "" {
		t.Fatalf("reauth with the old passkey: %d %+v", status, e)
	}
	_, res := registerPasskey(t, b, "Phone", ra.ReauthToken)
	if len(res.Status.Passkeys) != 2 {
		t.Fatalf("after adding a passkey on the new host: %+v", res.Status)
	}

	// --- the passkey of the second old host, another account
	c := newWeb(t, env, hostAlt)
	r2, _, _ := c.password(bob, pw)
	if len(r2.Methods) == 0 || r2.Methods[0] != "passkey" || len(r2.LegacyPasskeyHosts) != 1 || r2.LegacyPasskeyHosts[0] != hostOld2 {
		t.Fatalf("second old host, methods on the new host: %+v", r2)
	}
	if status, e := c.post("/api/auth/mfa/passkey/begin", map[string]string{"mfaToken": r2.MFAToken}, fresh(&req)); status != http.StatusOK || req.PublicKey.RPID != hostOld2 {
		t.Fatalf("mfa passkey begin (second old host): %d %+v %q", status, e, req.PublicKey.RPID)
	}
	// Signed on the old host itself, on another old host, or on a subdomain: refused.
	for i, origin := range []string{"https://" + hostOld2, "https://" + hostMain, "https://sub." + hostAlt, "https://sub." + hostOld2} {
		if i > 0 {
			if status, e := c.post("/api/auth/mfa/passkey/begin", map[string]string{"mfaToken": r2.MFAToken}, fresh(&req)); status != http.StatusOK {
				t.Fatalf("begin again: %d %+v", status, e)
			}
		}
		if status, _ := c.finish("/api/auth/mfa/passkey/finish", map[string]any{"mfaToken": r2.MFAToken, "credential": pk2.get(req, origin)}); status != http.StatusUnauthorized || c.signedIn() {
			t.Fatalf("second old host, assertion from origin %s: %d", origin, status)
		}
	}
	if status, e := c.post("/api/auth/mfa/passkey/begin", map[string]string{"mfaToken": r2.MFAToken}, fresh(&req)); status != http.StatusOK {
		t.Fatalf("begin: %d %+v", status, e)
	}
	if status, e := c.finish("/api/auth/mfa/passkey/finish", map[string]any{"mfaToken": r2.MFAToken, "credential": pk2.get(req, c.origin())}); status != http.StatusOK || !c.signedIn() {
		t.Fatalf("second old host's passkey on the new host: %d %+v", status, e)
	}
	// Usernameless with the second old host's relying party.
	q := newWeb(t, env, hostAlt)
	if status, e := q.post("/api/auth/passkey/begin", map[string]string{"rpId": hostOld2}, fresh(&req)); status != http.StatusOK || req.PublicKey.RPID != hostOld2 {
		t.Fatalf("passkey begin (second old): %d %+v", status, e)
	}
	if status, e := q.finish("/api/auth/passkey/finish", map[string]any{"token": req.Token, "credential": pk2.get(req, q.origin())}); status != http.StatusOK || !q.signedIn() {
		t.Fatalf("usernameless sign-in with the second old host's passkey: %d %+v", status, e)
	}
	// The old hosts are not related to each other, and take nothing from the new one.
	for _, tc := range []struct{ host, rpID string }{{hostOld2, hostMain}, {hostMain, hostOld2}, {hostOld2, hostAlt}, {hostAlt, "sub." + hostOld2}} {
		if status, e := newWeb(t, env, tc.host).post("/api/auth/passkey/begin", map[string]string{"rpId": tc.rpID}, nil); status != http.StatusBadRequest || e.Error.Code != "passkeys_unavailable" {
			t.Fatalf("relying party %s on %s: %d %+v", tc.rpID, tc.host, status, e)
		}
	}
}
