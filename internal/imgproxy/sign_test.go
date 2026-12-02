package imgproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/httpapi"
)

var testKey = bytes.Repeat([]byte{7}, 32)

func testSigner(now time.Time) *Signer {
	s := newSigner(func(context.Context) ([]byte, error) { return testKey, nil })
	s.now = func() time.Time { return now }
	s.active = func(context.Context, int64) (bool, error) { return true, nil }
	return s
}

// signedService is testService with a signer, where every request carries
// a session of the user its link names (the app page fetches the links it
// had signed with its own cookie).
func signedService(t *testing.T, now time.Time) *service {
	t.Helper()
	s, _ := testService(t)
	s.userID = func(r *http.Request) int64 {
		id, _ := strconv.ParseInt(r.URL.Query().Get("uid"), 10, 64)
		return id
	}
	s.signer = testSigner(now)
	return s
}

func get(s *service, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	if err := s.serve(w, httptest.NewRequest(http.MethodGet, path, nil)); err != nil {
		var e *httpapi.Error
		if !errors.As(err, &e) {
			w.Code = 500
			return w
		}
		w.Code = e.Status
		w.Body = bytes.NewBufferString(e.Code)
	}
	return w
}

func TestSignedLinks(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := signedService(t, now)
	const target = "http://img.example/img.png"
	link, err := s.signer.Sign(context.Background(), 42, target, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	exp := fmt.Sprint(now.Add(time.Hour).Unix())
	if !strings.HasPrefix(link, "/api/proxy/image?u="+url.QueryEscape(target)+"&uid=42&e="+exp+"&s=") {
		t.Fatalf("link = %s", link)
	}
	if w := get(s, link); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), pngBody) {
		t.Fatalf("signed link: %d %s", w.Code, w.Body)
	}

	// Without a session and without a signature: refused.
	if w := get(s, "/api/proxy/image?u="+url.QueryEscape(target)); w.Code != http.StatusForbidden {
		t.Errorf("unsigned without session: %d", w.Code)
	}

	q, _ := url.ParseQuery(strings.TrimPrefix(link, "/api/proxy/image?"))
	with := func(k, v string) string {
		c := url.Values{}
		for kk, vv := range q {
			c[kk] = vv
		}
		c.Set(k, v)
		return "/api/proxy/image?" + c.Encode()
	}
	forged := map[string]string{
		"other uid":      with("uid", "43"),
		"other url":      with("u", "http://img.example/logo.svg"),
		"later expiry":   with("e", fmt.Sprint(now.Add(2*time.Hour).Unix())),
		"tampered sig":   with("s", strings.ToUpper(q.Get("s"))),
		"empty sig":      with("s", ""),
		"padded uid":     with("uid", "042"),
		"no uid":         with("uid", ""),
		"sig of nothing": "/api/proxy/image?s=x",
	}
	for name, path := range forged {
		if w := get(s, path); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", name, w.Code)
		}
	}

	// Expired: the same link a second after its expiry.
	s.signer.now = func() time.Time { return now.Add(time.Hour + time.Second) }
	if w := get(s, link); w.Code != http.StatusForbidden {
		t.Errorf("expired link: %d, want 403", w.Code)
	}
	// A link that claims to live longer than MaxTTL is refused too.
	s.signer.now = func() time.Time { return now }
	long := testSigner(now.Add(MaxTTL)) // signed "in the future": expires now+2*MaxTTL
	far, _ := long.Sign(context.Background(), 42, target, MaxTTL)
	if w := get(s, far); w.Code != http.StatusForbidden {
		t.Errorf("link beyond MaxTTL: %d, want 403", w.Code)
	}
	// Sign caps the lifetime.
	capped, _ := s.signer.Sign(context.Background(), 42, target, 48*time.Hour)
	if !strings.Contains(capped, "&e="+fmt.Sprint(now.Add(MaxTTL).Unix())+"&") {
		t.Errorf("ttl not capped: %s", capped)
	}
}

func TestSignedLinkRateLimitPerUser(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := signedService(t, now)
	s.lim = newLimiter(0.0001, 1, perUserFetches)
	a, _ := s.signer.Sign(context.Background(), 1, "http://img.example/img.png", time.Hour)
	b, _ := s.signer.Sign(context.Background(), 2, "http://img.example/img.png", time.Hour)
	if w := get(s, a); w.Code != 200 {
		t.Fatalf("first: %d", w.Code)
	}
	if w := get(s, a); w.Code != http.StatusTooManyRequests {
		t.Errorf("second of uid 1: %d, want 429", w.Code)
	}
	if w := get(s, b); w.Code != 200 {
		t.Errorf("uid 2 has its own bucket: %d", w.Code)
	}
}

// An unsigned URL is never fetched, not even for a session: mail CSS that
// reaches the app's own pages (where requests carry the cookie) must not be
// able to name a URL and have it fetched.
func TestUnsignedNeverFetched(t *testing.T) {
	s, n := testService(t) // session user 1
	path := "/api/proxy/image?u=" + url.QueryEscape("http://img.example/img.png")
	if w := get(s, path); w.Code != http.StatusForbidden {
		t.Fatalf("unsigned with session: %d %s", w.Code, w.Body)
	}
	if len(n.dials) != 0 {
		t.Fatalf("dialed %v", n.dials)
	}
}

// With a session, only links signed for that session's user work: a link
// another account signed (POST /api/proxy/sign is open to every account) is
// refused, so it cannot be planted in a message as a tracker.
func TestOtherAccountsLinkRefused(t *testing.T) {
	s, n := testService(t) // session user 1
	other, _ := s.signer.Sign(context.Background(), 2, "http://img.example/img.png", time.Hour)
	if w := get(s, other); w.Code != http.StatusForbidden {
		t.Fatalf("link of user 2 in a session of user 1: %d %s", w.Code, w.Body)
	}
	if len(n.dials) != 0 {
		t.Fatalf("dialed %v", n.dials)
	}
	own, _ := s.signer.Sign(context.Background(), 1, "http://img.example/img.png", time.Hour)
	if w := get(s, own); w.Code != 200 {
		t.Fatalf("own link: %d %s", w.Code, w.Body)
	}
}

// A valid link without any session is refused before anything is dialed:
// the message frame (opaque origin) sends no cookie, so a link planted in a
// message never loads there, whoever signed it.
func TestNoSessionRefused(t *testing.T) {
	s, n := testService(t)
	own, _ := s.signer.Sign(context.Background(), 1, "http://img.example/img.png", time.Hour)
	s.userID = func(*http.Request) int64 { return 0 }
	if w := get(s, own); w.Code != http.StatusForbidden || w.Body.String() != "session_required" {
		t.Fatalf("signed link without a session: %d %s", w.Code, w.Body)
	}
	if len(n.dials) != 0 {
		t.Fatalf("dialed %v", n.dials)
	}
}

func postSign(s *service, body any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest(http.MethodPost, "/api/proxy/sign", bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	if err := s.sign(w, r); err != nil {
		var e *httpapi.Error
		if !errors.As(err, &e) {
			w.Code = 500
			return w
		}
		w.Code = e.Status
		w.Body = bytes.NewBufferString(e.Code)
	}
	return w
}

func TestSignEndpoint(t *testing.T) {
	now := time.Now()
	s, _ := testService(t) // session user 1
	s.signer = testSigner(now)
	in := []string{
		"https://img.example/a.png",
		"javascript:alert(1)",
		"data:image/png;base64,AAAA",
		"http://img.example/" + strings.Repeat("x", 2048),
		"https://user:pw@img.example/a.png",
		"",
		"http://img.example/img.png",
	}
	w := postSign(s, map[string]any{"urls": in})
	if w.Code != 200 {
		t.Fatalf("sign: %d %s", w.Code, w.Body)
	}
	var out signResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.URLs) != len(in) {
		t.Fatalf("got %d urls for %d", len(out.URLs), len(in))
	}
	for i := 1; i <= 5; i++ {
		if out.URLs[i] != "" {
			t.Errorf("invalid %q signed: %s", in[i], out.URLs[i])
		}
	}
	for _, i := range []int{0, 6} {
		q, err := url.ParseQuery(strings.TrimPrefix(out.URLs[i], "/api/proxy/image?"))
		if err != nil || q.Get("u") != in[i] {
			t.Fatalf("url %d: %s", i, out.URLs[i])
		}
		if uid, err := s.signer.Verify(context.Background(), q); err != nil || uid != 1 {
			t.Errorf("url %d: uid %d, %v", i, uid, err)
		}
	}
	// The signed link loads with the signer's session only.
	if w := get(s, out.URLs[6]); w.Code != 200 {
		t.Errorf("signed link from /sign: %d", w.Code)
	}
	s.userID = func(*http.Request) int64 { return 0 }
	if w := get(s, out.URLs[6]); w.Code != http.StatusForbidden {
		t.Errorf("signed link without a session: %d, want 403", w.Code)
	}
	s.userID = func(*http.Request) int64 { return 1 }

	many := make([]string, maxSignURLs+1)
	for i := range many {
		many[i] = "https://img.example/a.png"
	}
	if w := postSign(s, map[string]any{"urls": many}); w.Code != http.StatusBadRequest {
		t.Errorf("101 urls: %d, want 400", w.Code)
	}
	if w := postSign(s, map[string]any{"urls": many[:maxSignURLs]}); w.Code != 200 {
		t.Errorf("100 urls: %d", w.Code)
	}

	s.userID = func(*http.Request) int64 { return 0 }
	if w := postSign(s, map[string]any{"urls": in}); w.Code != http.StatusUnauthorized {
		t.Errorf("without session: %d", w.Code)
	}
}

func TestSignEndpointRateLimited(t *testing.T) {
	s, _ := testService(t)
	s.signer = testSigner(time.Now())
	codes := map[int]int{}
	for range signBurst + 5 {
		codes[postSign(s, map[string]any{"urls": []string{"https://img.example/a.png"}}).Code]++
	}
	if codes[http.StatusTooManyRequests] == 0 {
		t.Errorf("no 429 after %d calls: %v", signBurst+5, codes)
	}
}

func TestSignedLinkInactiveUser(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	s := signedService(t, now)
	active := map[int64]bool{42: true}
	lookups := 0
	s.signer.active = func(_ context.Context, uid int64) (bool, error) {
		lookups++
		return active[uid], nil
	}
	link, err := s.signer.Sign(context.Background(), 42, "http://img.example/img.png", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if w := get(s, link); w.Code != 200 {
		t.Fatalf("active user: %d %s", w.Code, w.Body)
	}
	active[42] = false // suspended
	if w := get(s, link); w.Code != 200 || lookups != 1 {
		t.Fatalf("within the cache TTL: %d, %d lookups", w.Code, lookups)
	}
	s.signer.now = func() time.Time { return now.Add(activeTTL) }
	if w := get(s, link); w.Code != http.StatusForbidden || w.Body.String() != "bad_signature" {
		t.Fatalf("suspended user: %d %s", w.Code, w.Body)
	}
	gone, _ := s.signer.Sign(context.Background(), 7, "http://img.example/img.png", time.Hour)
	if w := get(s, gone); w.Code != http.StatusForbidden {
		t.Fatalf("unknown user: %d", w.Code)
	}
	s.signer.active = nil
	s.signer.cache = map[int64]activeEntry{}
	if w := get(s, link); w.Code != http.StatusForbidden {
		t.Fatalf("no user lookup must refuse: %d", w.Code)
	}
}
