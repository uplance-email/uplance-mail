package accounts_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"uplancemail/internal/apptest"
	"uplancemail/internal/httpapi"
)

// ---------------------------------------------------------------- HTTP with a chosen Host

// web is an API client that reaches the server under a chosen host name, the
// way a browser on https://<host> would (passkeys are bound to it).
type web struct {
	t    *testing.T
	env  *apptest.Env
	c    *apptest.Client
	host string
}

func newWeb(t *testing.T, env *apptest.Env, host string) *web {
	return &web{t: t, env: env, c: env.Client(), host: host}
}

// on is the same browser (cookies, CSRF token) on another host name.
func (w *web) on(host string) *web { return &web{t: w.t, env: w.env, c: w.c, host: host} }

func (w *web) origin() string { return "http://" + w.host }

func (w *web) do(method, path string, body, out any) (int, apptest.APIError) {
	w.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			w.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, w.env.URL+path, rd)
	if err != nil {
		w.t.Fatal(err)
	}
	req.Host = w.host
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if w.c.CSRF != "" && method != http.MethodGet {
		req.Header.Set(httpapi.CSRFHeader, w.c.CSRF)
	}
	resp, err := w.c.HTTP.Do(req)
	if err != nil {
		w.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var e apptest.APIError
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if out != nil && len(data) > 0 {
			if err := json.Unmarshal(data, out); err != nil {
				w.t.Fatalf("%s %s: HTTP %d, body %q: %v", method, path, resp.StatusCode, data, err)
			}
		}
	} else if len(data) > 0 {
		_ = json.Unmarshal(data, &e)
	}
	return resp.StatusCode, e
}

func (w *web) get(path string, out any) (int, apptest.APIError) {
	return w.do(http.MethodGet, path, nil, out)
}
func (w *web) post(path string, body, out any) (int, apptest.APIError) {
	if body == nil {
		body = map[string]any{}
	}
	return w.do(http.MethodPost, path, body, out)
}

// loginResult is the body of a sign-in step: a session or a 2FA challenge.
type loginResult struct {
	CSRFToken    string   `json:"csrfToken"`
	MFARequired  bool     `json:"mfaRequired"`
	MFAToken     string   `json:"mfaToken"`
	Methods      []string `json:"methods"`
	PasskeyHosts []string `json:"passkeyHosts"`
	// Former web hosts whose passkeys of this user work here.
	LegacyPasskeyHosts []string `json:"legacyPasskeyHosts"`
}

// password does the first sign-in step.
func (w *web) password(email, password string) (loginResult, int, apptest.APIError) {
	w.t.Helper()
	var r loginResult
	status, e := w.post("/api/auth/login", map[string]string{"email": email, "password": password}, &r)
	if r.CSRFToken != "" {
		w.c.CSRF = r.CSRFToken
	}
	return r, status, e
}

// signedIn reports whether the browser has a session.
func (w *web) signedIn() bool {
	status, _ := w.get("/api/me", nil)
	return status == http.StatusOK
}

// finish posts a second-step request and adopts the session it opens.
func (w *web) finish(path string, body any) (int, apptest.APIError) {
	w.t.Helper()
	var r loginResult
	status, e := w.post(path, body, &r)
	if r.CSRFToken != "" {
		w.c.CSRF = r.CSRFToken
	}
	return status, e
}

type twoFAStatus struct {
	Enabled  bool `json:"enabled"`
	TOTP     bool `json:"totp"`
	Passkeys []struct {
		ID         int64   `json:"id"`
		Name       string  `json:"name"`
		Host       string  `json:"host"`
		UsableHere bool    `json:"usableHere"`
		LastUsedAt *string `json:"lastUsedAt"`
	} `json:"passkeys"`
	RecoveryCodesLeft int  `json:"recoveryCodesLeft"`
	PasskeysAvailable bool `json:"passkeysAvailable"`
	RequiredForAdmins bool `json:"requiredForAdmins"`
}

type changeResult struct {
	Status        twoFAStatus `json:"status"`
	RecoveryCodes []string    `json:"recoveryCodes"`
}

// reauth confirms the password (and second factor) and returns the token for one change.
func (w *web) reauth(password, code string) string {
	w.t.Helper()
	var out struct {
		ReauthToken string `json:"reauthToken"`
	}
	if status, e := w.post("/api/account/2fa/reauth", map[string]string{"password": password, "code": code}, &out); status != http.StatusOK {
		w.t.Fatalf("reauth: %d %+v", status, e)
	}
	return out.ReauthToken
}

// ---------------------------------------------------------------- clock and authenticator app

// clock steps the auth service's time: every TOTP code is accepted once, so
// tests move to a fresh 30 s step for each sign-in.
type clock struct{ now time.Time }

func newClock(env *apptest.Env) *clock {
	c := &clock{now: time.Now()}
	env.App.Auth.SetClock(func() time.Time { return c.now })
	return c
}

func (c *clock) step() { c.now = c.now.Add(30 * time.Second) }

// code is what the authenticator app shows at the service's current time.
func (c *clock) code(t *testing.T, secret string) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, c.now)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// enrollTOTP turns the authenticator app on for a signed-in browser and
// returns its secret and the recovery codes.
func enrollTOTP(t *testing.T, w *web, clk *clock, password, code string) (secret string, recovery []string) {
	t.Helper()
	var setup struct{ Secret, URL, QR string }
	if status, e := w.post("/api/account/2fa/totp/begin", map[string]string{"reauthToken": w.reauth(password, code)}, &setup); status != http.StatusOK {
		t.Fatalf("totp begin: %d %+v", status, e)
	}
	var res changeResult
	if status, e := w.post("/api/account/2fa/totp/confirm", map[string]string{"code": clk.code(t, setup.Secret)}, &res); status != http.StatusOK {
		t.Fatalf("totp confirm: %d %+v", status, e)
	}
	if !res.Status.Enabled || !res.Status.TOTP {
		t.Fatalf("2FA not on after confirming: %+v", res.Status)
	}
	clk.step()
	return setup.Secret, res.RecoveryCodes
}

// ---------------------------------------------------------------- a software passkey

var b64 = base64.RawURLEncoding

// passkey is a software authenticator holding one discoverable ES256 credential.
type passkey struct {
	t          *testing.T
	key        *ecdsa.PrivateKey
	id         []byte
	rpID       string
	userHandle []byte
	counter    uint32
	uv         bool // performs user verification (PIN/biometry)
}

func newPasskey(t *testing.T) *passkey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &passkey{t: t, key: key, id: id, uv: true}
}

func (p *passkey) authData(rpID string, attested bool) []byte {
	hash := sha256.Sum256([]byte(rpID))
	flags := byte(0x01) // user present
	if p.uv {
		flags |= 0x04
	}
	if attested {
		flags |= 0x40
	}
	p.counter++
	out := append([]byte{}, hash[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, p.counter)
	if attested {
		out = append(out, make([]byte, 16)...) // AAGUID
		out = binary.BigEndian.AppendUint16(out, uint16(len(p.id)))
		out = append(out, p.id...)
		x, y := p.key.X.FillBytes(make([]byte, 32)), p.key.Y.FillBytes(make([]byte, 32))
		// COSE_Key: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
		out = append(out, 0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20)
		out = append(out, x...)
		out = append(out, 0x22, 0x58, 0x20)
		out = append(out, y...)
	}
	return out
}

func clientData(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

// creationOptions / requestOptions are the parts of the server's options the authenticator needs.
type creationOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		ExcludeCredentials []struct {
			ID string `json:"id"`
		} `json:"excludeCredentials"`
	} `json:"publicKey"`
	Token string `json:"token"`
}

type requestOptions struct {
	PublicKey struct {
		Challenge        string `json:"challenge"`
		RPID             string `json:"rpId"`
		UserVerification string `json:"userVerification"`
		AllowCredentials []struct {
			ID string `json:"id"`
		} `json:"allowCredentials"`
	} `json:"publicKey"`
	Token string `json:"token"`
}

// create answers navigator.credentials.create.
func (p *passkey) create(opts creationOptions, origin string) map[string]any {
	p.rpID = opts.PublicKey.RP.ID
	p.userHandle, _ = b64.DecodeString(opts.PublicKey.User.ID)
	authData := p.authData(p.rpID, true)
	// attestationObject: {"fmt": "none", "attStmt": {}, "authData": bytes}
	att := []byte{0xA3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xA0,
		0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x58, byte(len(authData))}
	att = append(att, authData...)
	return map[string]any{
		"id": b64.EncodeToString(p.id), "rawId": b64.EncodeToString(p.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(clientData("webauthn.create", opts.PublicKey.Challenge, origin)),
			"attestationObject": b64.EncodeToString(att),
			"transports":        []string{"internal"},
		},
		"clientExtensionResults": map[string]any{},
	}
}

// get answers navigator.credentials.get the way a browser on origin would:
// it signs with the RP ID it has the credential for.
func (p *passkey) get(opts requestOptions, origin string) map[string]any {
	authData := p.authData(p.rpID, false)
	cd := clientData("webauthn.get", opts.PublicKey.Challenge, origin)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, authData...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, digest[:])
	if err != nil {
		p.t.Fatal(err)
	}
	return map[string]any{
		"id": b64.EncodeToString(p.id), "rawId": b64.EncodeToString(p.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(cd),
			"authenticatorData": b64.EncodeToString(authData),
			"signature":         b64.EncodeToString(sig),
			"userHandle":        b64.EncodeToString(p.userHandle),
		},
		"clientExtensionResults": map[string]any{},
	}
}

// registerPasskey adds a passkey for the browser's host.
func registerPasskey(t *testing.T, w *web, name, reauthToken string) (*passkey, changeResult) {
	t.Helper()
	var opts creationOptions
	if status, e := w.post("/api/account/2fa/passkeys/begin", map[string]string{"reauthToken": reauthToken, "name": name}, &opts); status != http.StatusOK {
		t.Fatalf("passkey begin: %d %+v", status, e)
	}
	if opts.PublicKey.RP.ID != w.host {
		t.Fatalf("relying party %q, want the request host %q", opts.PublicKey.RP.ID, w.host)
	}
	pk := newPasskey(t)
	var res changeResult
	if status, e := w.post("/api/account/2fa/passkeys/finish", map[string]any{"token": opts.Token, "credential": pk.create(opts, w.origin())}, &res); status != http.StatusOK {
		t.Fatalf("passkey finish: %d %+v", status, e)
	}
	return pk, res
}
