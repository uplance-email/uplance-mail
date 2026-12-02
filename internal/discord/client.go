package discord

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// The only host the server talks to. Fixed: nothing a user or an admin types
// ends up in a URL except snowflake ids, which are validated.
const (
	authorizeURL = "https://discord.com/oauth2/authorize"
	tokenURL     = "https://discord.com/api/oauth2/token"
	revokeURL    = "https://discord.com/api/oauth2/token/revoke"
	apiBase      = "https://discord.com/api/v10"
)

const (
	callTimeout = 10 * time.Second
	maxResponse = 64 << 10 // bytes read from any answer but a member list
	// maxListResponse: a page of 1000 members (with nicknames, avatars,
	// flags) stays well below this.
	maxListResponse = 4 << 20
	maxRetryAfter   = 5 * time.Second
	maxErrorText    = 200
	// defaultBackoff is the pause after a 429 that names no Retry-After.
	defaultBackoff = time.Second
)

// Test hooks (export_test.go): every call goes through testTransport, and
// retries and the resync pace are quick.
var (
	testTransport http.RoundTripper
	retryWait     = func(d time.Duration) time.Duration { return d }
)

// apiError is a failed Discord call. Its text never carries a secret
// (redact) nor a Discord user id.
type apiError struct {
	status int    // HTTP status; 0 = no answer
	code   int    // Discord's JSON error code (10007 = unknown member)
	reason string // redacted, short
}

func (e *apiError) Error() string {
	if e.status == 0 {
		return "discord: " + e.reason
	}
	return fmt.Sprintf("discord: %d %s", e.status, e.reason)
}

// Discord JSON error codes we act on.
const (
	codeUnknownMember = 10007
	codeUnknownUser   = 10013
)

// gone reports whether err says the member (or user) does not exist: they
// left the guild or deleted their Discord account. Nothing to do then.
func gone(err error) bool {
	var ae *apiError
	if !errors.As(err, &ae) {
		return false
	}
	return ae.status == http.StatusNotFound && (ae.code == codeUnknownMember || ae.code == codeUnknownUser || ae.code == 0)
}

// client calls Discord with the configured credentials.
type client struct {
	cfg  *config
	http *http.Client
	now  func() time.Time
	// blockedUntil (unix ns): after a 429, no call of this module goes out
	// before Discord's Retry-After has passed. Calls made meanwhile fail at
	// once (status 429, see backingOff), so a busy page or worker never
	// piles up invalid requests against the shared IP.
	blockedUntil atomic.Int64
}

// backingOff reports whether err is a call refused locally during a back-off
// (or a 429 from Discord): the caller should stop its batch.
func backingOff(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.status == http.StatusTooManyRequests
}

// holdOff blocks every call for d (never shortening a longer block).
func (c *client) holdOff(d time.Duration) {
	until := c.now().Add(d).UnixNano()
	for {
		cur := c.blockedUntil.Load()
		if cur >= until || c.blockedUntil.CompareAndSwap(cur, until) {
			return
		}
	}
}

// blocked is the time left of the current back-off.
func (c *client) blocked() time.Duration {
	return time.Duration(c.blockedUntil.Load() - c.now().UnixNano())
}

func newClient(cfg *config) *client {
	cl := &http.Client{Timeout: callTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if testTransport != nil {
		cl.Transport = testTransport
	}
	return &client{cfg: cfg, http: cl, now: time.Now}
}

// redact removes every configured secret, and anything shaped like a token,
// from s.
func (c *client) redact(s string) string { return c.cfg.redact(s) }

var tokenLike = regexp.MustCompile(`[A-Za-z0-9_\-]{24,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{20,}|(?i)(bearer|bot)\s+\S+`)

func (c *config) redact(s string) string {
	for _, sec := range []string{c.clientSecret, c.botToken} {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "[redacted]")
		}
	}
	s = tokenLike.ReplaceAllString(s, "[redacted]")
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > maxErrorText {
		s = string(r[:maxErrorText])
	}
	return s
}

// do sends one request (and repeats it once after a short 429) and decodes
// a 2xx JSON answer into out. auth is the Authorization header value. While
// a back-off from an earlier 429 lasts, nothing is sent.
func (c *client) do(ctx context.Context, method, target, auth, contentType string, body []byte, out any) error {
	return c.doN(ctx, method, target, auth, contentType, body, out, maxResponse)
}

// doN is do with limit bytes read from the answer (a member list is larger
// than any other answer).
func (c *client) doN(ctx context.Context, method, target, auth, contentType string, body []byte, out any, limit int64) error {
	if c.cfg.offline && testTransport == nil {
		return &apiError{reason: "offline mode"}
	}
	for attempt := 1; ; attempt++ {
		// The retry below has waited Retry-After itself.
		if attempt == 1 && c.blocked() > 0 {
			return &apiError{status: http.StatusTooManyRequests, reason: "rate limited, backing off"}
		}
		status, resp, header, err := c.once(ctx, method, target, auth, contentType, body, limit)
		if err != nil {
			return &apiError{reason: c.redact(scrub(err))}
		}
		if status/100 == 2 {
			if out != nil && len(resp) > 0 {
				if json.Unmarshal(resp, out) != nil {
					return &apiError{status: status, reason: "unreadable answer"}
				}
			}
			return nil
		}
		var e struct {
			Message    string  `json:"message"`
			Code       int     `json:"code"`
			Error      string  `json:"error"`
			RetryAfter float64 `json:"retry_after"`
		}
		_ = json.Unmarshal(resp, &e)
		reason := e.Message
		if reason == "" {
			reason = e.Error
		}
		if reason == "" {
			reason = http.StatusText(status)
		}
		ae := &apiError{status: status, code: e.Code, reason: c.redact(reason)}
		if status != http.StatusTooManyRequests {
			return ae
		}
		wait := time.Duration(e.RetryAfter * float64(time.Second))
		if wait <= 0 {
			if s, err := strconv.ParseFloat(header.Get("Retry-After"), 64); err == nil {
				wait = time.Duration(s * float64(time.Second))
			}
		}
		if wait <= 0 {
			wait = defaultBackoff
		}
		c.holdOff(wait)
		if attempt > 1 || wait > maxRetryAfter {
			return ae
		}
		select {
		case <-ctx.Done():
			return ae
		case <-time.After(retryWait(wait)):
		}
	}
}

func (c *client) once(ctx context.Context, method, target, auth, contentType string, body []byte, limit int64) (int, []byte, http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return 0, nil, nil, errors.New("bad request")
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	req.Header.Set("User-Agent", "DiscordBot (https://uplance.cloud, 1) UplanceMail")
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
	return resp.StatusCode, b, resp.Header, nil
}

// scrub turns a transport error into a short text without the URL.
func scrub(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Timeout() {
			return "timeout"
		}
		return ue.Op + ": " + ue.Err.Error()
	}
	return err.Error()
}

func (c *client) bot() string { return "Bot " + c.cfg.botToken }

func (c *client) json(ctx context.Context, method, path string, body, out any) error {
	var b []byte
	ct := ""
	if body != nil {
		var err error
		if b, err = json.Marshal(body); err != nil {
			return err
		}
		ct = "application/json"
	}
	return c.do(ctx, method, apiBase+path, c.bot(), ct, b, out)
}

// ---------------------------------------------------------------- OAuth2

// authorizeLink is where the browser goes to approve the link.
func (c *client) authorizeLink(state string) string {
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", c.cfg.clientID)
	q.Set("scope", "identify guilds.join")
	q.Set("state", state)
	q.Set("redirect_uri", c.cfg.redirectURI)
	q.Set("prompt", "consent")
	return authorizeURL + "?" + q.Encode()
}

// exchange trades the authorization code for the user's access token. The
// token lives in memory for the callback only.
func (c *client) exchange(ctx context.Context, code string) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", c.cfg.redirectURI)
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	basic := "Basic " + basicAuth(c.cfg.clientID, c.cfg.clientSecret)
	if err := c.do(ctx, http.MethodPost, tokenURL, basic, "application/x-www-form-urlencoded", []byte(form.Encode()), &out); err != nil {
		return "", err
	}
	if out.AccessToken == "" {
		return "", &apiError{status: http.StatusOK, reason: "no access token"}
	}
	return out.AccessToken, nil
}

// revoke ends the access token right after the callback used it.
func (c *client) revoke(ctx context.Context, token string) error {
	form := url.Values{}
	form.Set("token", token)
	form.Set("token_type_hint", "access_token")
	basic := "Basic " + basicAuth(c.cfg.clientID, c.cfg.clientSecret)
	return c.do(ctx, http.MethodPost, revokeURL, basic, "application/x-www-form-urlencoded", []byte(form.Encode()), nil)
}

func basicAuth(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(user) + ":" + url.QueryEscape(pass)))
}

// discordUser is what we read of a Discord user (never stored but the id).
type discordUser struct {
	ID            string `json:"id"`
	Username      string `json:"username"`
	Discriminator string `json:"discriminator"`
}

// name is how Discord shows the user: "name", or "name#1234" for the old
// accounts that still have a discriminator.
func (u *discordUser) name() string {
	if u.Discriminator != "" && u.Discriminator != "0" {
		return u.Username + "#" + u.Discriminator
	}
	return u.Username
}

// me reads the user behind an access token.
func (c *client) me(ctx context.Context, token string) (*discordUser, error) {
	var u discordUser
	if err := c.do(ctx, http.MethodGet, apiBase+"/users/@me", "Bearer "+token, "", nil, &u); err != nil {
		return nil, err
	}
	if !snowflake(u.ID) {
		return nil, &apiError{status: http.StatusOK, reason: "no user id"}
	}
	return &u, nil
}

// user reads a user by id with the bot token (for the settings display).
func (c *client) user(ctx context.Context, id string) (*discordUser, error) {
	var u discordUser
	if err := c.json(ctx, http.MethodGet, "/users/"+id, nil, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

// ---------------------------------------------------------------- guild

// join adds the user to the guild with their access token (201), or does
// nothing when they are a member already (204).
func (c *client) join(ctx context.Context, userID, token string) error {
	return c.json(ctx, http.MethodPut, "/guilds/"+c.cfg.guildID+"/members/"+userID, map[string]string{"access_token": token}, nil)
}

func (c *client) addRole(ctx context.Context, userID, roleID string) error {
	return c.json(ctx, http.MethodPut, "/guilds/"+c.cfg.guildID+"/members/"+userID+"/roles/"+roleID, nil, nil)
}

func (c *client) removeRole(ctx context.Context, userID, roleID string) error {
	return c.json(ctx, http.MethodDelete, "/guilds/"+c.cfg.guildID+"/members/"+userID+"/roles/"+roleID, nil, nil)
}

// guildMember is one entry of the member list: the user id, whether it is a
// bot, and the role ids held. Nothing else is read.
type guildMember struct {
	User struct {
		ID  string `json:"id"`
		Bot bool   `json:"bot"`
	} `json:"user"`
	Roles []string `json:"roles"`
}

// listMembers reads one page of the guild's members (ascending ids, those
// after the id after; "" = from the start). Needs the "Server Members
// Intent" of the bot (Developer Portal → Bot), else Discord answers 403.
func (c *client) listMembers(ctx context.Context, after string, limit int) ([]guildMember, error) {
	q := url.Values{}
	q.Set("limit", strconv.Itoa(limit))
	if after != "" {
		q.Set("after", after)
	}
	var out []guildMember
	err := c.doN(ctx, http.MethodGet, apiBase+"/guilds/"+c.cfg.guildID+"/members?"+q.Encode(), c.bot(), "", nil, &out, maxListResponse)
	return out, err
}

// guildOwner reads the id of the guild's owner.
func (c *client) guildOwner(ctx context.Context) (string, error) {
	var g struct {
		OwnerID string `json:"owner_id"`
	}
	if err := c.json(ctx, http.MethodGet, "/guilds/"+c.cfg.guildID, nil, &g); err != nil {
		return "", err
	}
	return g.OwnerID, nil
}

// snowflakeRe: Discord ids are unsigned 64-bit integers in decimal.
var snowflakeRe = regexp.MustCompile(`^[1-9][0-9]{14,19}$`)

func snowflake(s string) bool {
	if !snowflakeRe.MatchString(s) {
		return false
	}
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}
