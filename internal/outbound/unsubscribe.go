package outbound

// One-click unsubscribe for pool mail (RFC 2369, RFC 8058; docs/BULK.md).
// A pool message without a List-Unsubscribe of its own gets, per remote
// recipient,
//
//	List-Unsubscribe: <https://<host>/u/<token>>
//	List-Unsubscribe-Post: List-Unsubscribe=One-Click
//
// (both DKIM-signed, see dkimHeaders). The token is
//
//	base64url(2 || E(uid) (16) || h (16) || tag (16))
//	E   = AES-128 of (uid (8 bytes) || 8 zero bytes) under kUID
//	h   = HMAC-SHA256(kRcpt, uid || lowercased recipient)[:16]
//	tag = HMAC-SHA256(kTag, 2 || E(uid) || h)[:16]
//
// uid is the paying account (bill_to) whose suppression list it is; the
// token shows neither it nor the address, and h differs per sender, so two
// senders' lists or links cannot be matched against each other. The server
// checks a token without a lookup. Neither the URL (and whatever logs it on
// the way) nor the suppression list (outbound_suppressions: uid, h) holds
// the address. Note: whoever holds the key (the database, unless
// UPLANCEMAIL_OUTBOUND_UNSUBSCRIBE_SECRET keeps it elsewhere) can test
// whether a given address is on a list: pseudonymous, not anonymous.
//
// POST /u/<token> (no session, no CSRF token: the receiving provider posts
// it, RFC 8058) adds h to the list; GET shows a page with a button that
// posts, so a link scanner that fetches the URL unsubscribes nobody.

import (
	"context"
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"net/http"
	"slices"
	"strings"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/outbound/sendpool"
	"uplancemail/internal/store"
)

// unsubSettingKey keeps the generated key when UPLANCEMAIL_OUTBOUND_
// UNSUBSCRIBE_SECRET is not set; unsubKeyIDKey the fingerprint of the key
// in use, so a changed key is noticed at start (ensureUnsubSecret). The key
// must stay the same: the stored suppressions are keyed with it.
const (
	unsubSettingKey = "outbound.unsubscribe_secret"
	unsubKeyIDKey   = "outbound.unsubscribe_key_id"
)

const tokenVersion = 2

// Limits of /u/ (memory only, like every limit keyed by a client address).
// A valid token is never refused for its client's address: providers post
// one-click unsubscribes from a few shared addresses. Invalid tokens are
// limited per client. Each kind of request has a global cap of its own, so
// a flood of invalid tokens or page views cannot crowd out the one-click
// unsubscribes (RFC 8058) that a sender is obliged to honour; theirs only
// protects the store's single writer.
var (
	unsubBadLimit       = auth.Limit{Max: 30, Window: time.Minute}
	unsubBadGlobalLimit = auth.Limit{Max: 3000, Window: time.Minute}
	unsubViewLimit      = auth.Limit{Max: 3000, Window: time.Minute}
	unsubPostLimit      = auth.Limit{Max: 20000, Window: time.Minute}
)

// Suppression sources and the bounce statuses that put a recipient on the
// list: the address does not exist (5.1.1, 5.1.10 null MX), its domain
// does not (5.1.2), or its mailbox is disabled (5.2.1). Refusals for
// policy, reputation, content or DMARC (5.7.x and the rest) say nothing
// about the address and do not count. Bounce entries expire after
// bounceSuppressionAge; unsubscribes stay until the account is deleted.
const (
	sourceUnsubscribe    = "unsubscribe"
	sourceBounce         = "bounce"
	bounceSuppressionAge = 365 * 24 * time.Hour
)

var hardBounceStatus = []string{"5.1.1", "5.1.2", "5.1.10", "5.2.1"}

// hardBounce reports whether a delivery outcome of pool mail puts the
// recipient on the suppression list: a receiver's permanent reply with one
// of hardBounceStatus, or a null MX (RFC 7505) of the recipient's domain.
func hardBounce(o outcome) bool {
	if !o.perm || o.local || !slices.Contains(hardBounceStatus, o.status) {
		return false
	}
	return (o.code >= 500 && o.code < 600) || (o.code == 0 && o.status == "5.1.10")
}

// unsubKeys are derived from the secret, one per purpose.
type unsubKeys struct {
	rcpt, tag, uid []byte
}

func deriveUnsubKeys(secret []byte) *unsubKeys {
	d := func(label string) []byte {
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(label))
		return m.Sum(nil)
	}
	return &unsubKeys{rcpt: d("uplancemail unsubscribe rcpt v2"), tag: d("uplancemail unsubscribe tag v2"),
		uid: d("uplancemail unsubscribe uid v2")[:16]}
}

// unsubKeyID is the stored fingerprint of a secret (not the secret).
func unsubKeyID(secret string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("uplancemail unsubscribe key id"))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// rcptHash is the stored form of a recipient on account uid's list.
func (k *unsubKeys) rcptHash(uid int64, addr string) []byte {
	m := hmac.New(sha256.New, k.rcpt)
	m.Write(binary.BigEndian.AppendUint64(nil, uint64(uid)))
	m.Write([]byte(strings.ToLower(strings.TrimSpace(addr))))
	return m.Sum(nil)[:16]
}

func (k *unsubKeys) sealUID(uid int64) []byte {
	c, _ := aes.NewCipher(k.uid)
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], uint64(uid))
	c.Encrypt(b[:], b[:])
	return b[:]
}

func (k *unsubKeys) openUID(e []byte) (int64, bool) {
	c, _ := aes.NewCipher(k.uid)
	var b [16]byte
	c.Decrypt(b[:], e)
	for _, x := range b[8:] {
		if x != 0 {
			return 0, false
		}
	}
	uid := int64(binary.BigEndian.Uint64(b[:8]))
	return uid, uid > 0
}

func (k *unsubKeys) tagOf(body []byte) []byte {
	m := hmac.New(sha256.New, k.tag)
	m.Write(body)
	return m.Sum(nil)[:16]
}

// token builds the link token for recipient rcpt of uid's mail.
func (k *unsubKeys) token(uid int64, rcpt string) string {
	b := make([]byte, 0, 49)
	b = append(b, tokenVersion)
	b = append(b, k.sealUID(uid)...)
	b = append(b, k.rcptHash(uid, rcpt)...)
	b = append(b, k.tagOf(b)...)
	return base64.RawURLEncoding.EncodeToString(b)
}

// parse checks a token and returns its account and recipient hash.
func (k *unsubKeys) parse(tok string) (uid int64, h []byte, ok bool) {
	// Strict: one spelling per token (no ignored trailing bits).
	b, err := base64.RawURLEncoding.Strict().DecodeString(tok)
	if err != nil || len(b) != 49 || b[0] != tokenVersion {
		return 0, nil, false
	}
	if !hmac.Equal(b[33:], k.tagOf(b[:33])) {
		return 0, nil, false
	}
	if uid, ok = k.openUID(b[1:17]); !ok {
		return 0, nil, false
	}
	return uid, b[17:33], true
}

// ensureUnsubSecret makes sure the key exists (Start) and is the one the
// stored suppressions and the links already sent were made with. A key that
// appeared, changed or disappeared (UPLANCEMAIL_OUTBOUND_UNSUBSCRIBE_SECRET
// set, changed or removed; the generated one lost) refuses the start,
// unless UPLANCEMAIL_OUTBOUND_UNSUBSCRIBE_ROTATE=1 says it is on purpose.
func (q *Queue) ensureUnsubSecret(ctx context.Context) error {
	stored, _, err := q.st.GetSetting(ctx, unsubSettingKey)
	if err != nil {
		return err
	}
	known, _, err := q.st.GetSetting(ctx, unsubKeyIDKey)
	if err != nil {
		return err
	}
	if known == "" && stored != "" {
		known = unsubKeyID(stored) // set up before fingerprints were kept
	}
	secret, generated := q.opts.UnsubSecret, false
	if secret == "" {
		secret = stored
	}
	if secret == "" {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			return err
		}
		secret, generated = hex.EncodeToString(b[:]), true
	}
	id := unsubKeyID(secret)
	if known != "" && known != id {
		if !q.opts.UnsubRotate {
			return errors.New("outbound: the one-click unsubscribe key is not the one in use (UPLANCEMAIL_OUTBOUND_UNSUBSCRIBE_SECRET " +
				"set, changed or removed?): links already sent and the stored unsubscribe lists would stop working. Restore the " +
				"previous key, or start once with UPLANCEMAIL_OUTBOUND_UNSUBSCRIBE_ROTATE=1 to replace it on purpose (docs/BULK.md)")
		}
		q.log.Warn("one-click unsubscribe key replaced (rotation): earlier links and stored unsubscribes no longer match")
	}
	if generated {
		if err := q.st.SetSetting(ctx, unsubSettingKey, secret); err != nil {
			return err
		}
	}
	if known != id {
		return q.st.SetSetting(ctx, unsubKeyIDKey, id)
	}
	return nil
}

// unsubKeys returns the keys, nil while there is no secret (then no link is
// added and nothing is suppressed).
func (q *Queue) unsubKeys(ctx context.Context) *unsubKeys {
	q.unsubMu.Lock()
	defer q.unsubMu.Unlock()
	if q.unsubKey != nil {
		return q.unsubKey
	}
	secret := q.opts.UnsubSecret
	if secret == "" {
		v, ok, err := q.st.GetSetting(ctx, unsubSettingKey)
		if err != nil || !ok || v == "" {
			return nil
		}
		secret = v
	}
	q.unsubKey = deriveUnsubKeys([]byte(secret))
	return q.unsubKey
}

// unsubHeaders are the header fields added to the copy for rcpt of a pool
// message paid by uid ("" without a key or base URL).
func (q *Queue) unsubHeaders(ctx context.Context, uid int64, rcpt string) string {
	k := q.unsubKeys(ctx)
	if k == nil || q.publicURL == "" || uid <= 0 {
		return ""
	}
	return "List-Unsubscribe: <" + q.publicURL + "/u/" + k.token(uid, rcpt) + ">\r\n" +
		"List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
}

// suppressed counts the recipients a submission left out, by why.
type suppressed struct{ unsubscribed, undeliverable int }

// reason is what the sender is told when every recipient was left out.
// code is the API error code when every recipient was left out.
func (s suppressed) code() string {
	switch {
	case s.undeliverable == 0:
		return "recipient_unsubscribed"
	case s.unsubscribed == 0:
		return "recipient_undeliverable"
	}
	return "recipient_suppressed"
}

func (s suppressed) reason() string {
	switch {
	case s.undeliverable == 0:
		return "unsubscribed from your mail (one-click unsubscribe); not sent"
	case s.unsubscribed == 0:
		return "undeliverable: earlier mail to this address bounced permanently; not sent"
	}
	return "unsubscribed from your mail or undeliverable (an earlier permanent bounce); not sent"
}

// dropSuppressed leaves out the recipients on owner's suppression list.
func (q *Queue) dropSuppressed(ctx context.Context, tx *store.Tx, owner int64, rcpts []string) ([]string, suppressed, error) {
	var s suppressed
	k := q.unsubKeys(ctx)
	if k == nil || owner <= 0 {
		return rcpts, s, nil
	}
	keep := make([]string, 0, len(rcpts))
	for _, r := range rcpts {
		var source string
		err := tx.QueryRowContext(ctx, `SELECT source FROM outbound_suppressions WHERE user_id = ? AND rcpt_hash = ?`, owner, k.rcptHash(owner, r)).Scan(&source)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			keep = append(keep, r)
		case err != nil:
			return nil, s, err
		case source == sourceBounce:
			s.undeliverable++
		default:
			s.unsubscribed++
		}
	}
	return keep, s, nil
}

// suppress puts a recipient hash on owner's list (nothing when the account
// is gone). An unsubscribe always wins over a bounce entry (which would
// expire); a new bounce only refreshes an earlier bounce entry. added
// reports whether the recipient is newly on the list for source (a new
// entry, or a bounce entry turned into an unsubscribe).
func suppress(ctx context.Context, tx *store.Tx, owner int64, h []byte, source string, now time.Time) (added bool, err error) {
	var old string
	err = tx.QueryRowContext(ctx, `SELECT source FROM outbound_suppressions WHERE user_id = ? AND rcpt_hash = ?`, owner, h).Scan(&old)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	conflict := `ON CONFLICT (user_id, rcpt_hash) DO UPDATE SET source = 'unsubscribe', created_at = excluded.created_at`
	if source == sourceBounce {
		conflict = `ON CONFLICT (user_id, rcpt_hash) DO UPDATE SET created_at = excluded.created_at WHERE source = 'bounce'`
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO outbound_suppressions (user_id, rcpt_hash, source, created_at)
		SELECT ?1, ?2, ?3, ?4 WHERE EXISTS (SELECT 1 FROM users WHERE id = ?1) `+conflict, owner, h, source, now.UnixMilli())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0 && old != source, nil
}

// expireBounceSuppressions drops bounce entries older than a year: an
// address may exist again. Unsubscribes stay.
func (q *Queue) expireBounceSuppressions(ctx context.Context, tx *store.Tx) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM outbound_suppressions WHERE source = 'bounce' AND created_at < ?`,
		q.now().Add(-bounceSuppressionAge).UnixMilli())
	return err
}

// SuppressionCount is the number of recipients on a paying account's
// suppression list, by source.
func SuppressionCount(ctx context.Context, st *store.Store, userID int64) (unsubscribed, undeliverable int64, err error) {
	return countSuppressions(ctx, st.Reader(), userID)
}

func countSuppressions(ctx context.Context, db sendpool.Queryer, userID int64) (unsubscribed, undeliverable int64, err error) {
	err = db.QueryRowContext(ctx, `SELECT COALESCE(sum(source = 'unsubscribe'), 0), COALESCE(sum(source = 'bounce'), 0)
		FROM outbound_suppressions WHERE user_id = ?`, userID).Scan(&unsubscribed, &undeliverable)
	return unsubscribed, undeliverable, err
}

func init() { sendpool.CountSuppressions = countSuppressions }

// POST /api/admin/outbound/suppressions/remove {userId, address}: an
// administrator takes one recipient off an account's list (the customer
// asks, e.g. a bounce that was a temporary fault). The address is hashed
// here and stored nowhere, not in the audit entry either. Rank rules as
// for every change of an account (ActOn); the owner also on their own.
func (q *Queue) handleSuppressionRemove(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		UserID  int64  `json:"userId"`
		Address string `json:"address"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	addr := strings.TrimSpace(strings.Trim(strings.TrimSpace(in.Address), "<>"))
	if _, err := normalizeAddr(addr); err != nil || in.UserID <= 0 {
		return httpapi.Invalid(map[string]string{"address": "Enter a valid email address."})
	}
	me := httpapi.UserFrom(ctx)
	var target *store.User
	var err error
	if in.UserID == me.ID && me.Can(store.PermOwner) {
		target, err = q.st.UserByID(ctx, in.UserID)
	} else {
		target, err = q.api.ActOn(ctx, in.UserID)
	}
	if err != nil {
		return err
	}
	k := q.unsubKeys(ctx)
	if k == nil {
		return httpapi.ErrNotFound
	}
	h := k.rcptHash(target.ID, addr)
	var source string
	err = q.st.Write(ctx, func(tx *store.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT source FROM outbound_suppressions WHERE user_id = ? AND rcpt_hash = ?`, target.ID, h).Scan(&source); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM outbound_suppressions WHERE user_id = ? AND rcpt_hash = ?`, target.ID, h); err != nil {
			return err
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: me.ID, Actor: "web", Action: "outbound.suppression.remove", Target: target.Email,
			Detail: map[string]any{"source": source}})
	})
	if errors.Is(err, sql.ErrNoRows) {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]string{"source": source})
	return nil
}

// ---------------------------------------------------------------- /u/<token>

func (q *Queue) unsubRoutes(api *httpapi.Server) {
	api.Handle("GET /u/{token}", http.HandlerFunc(q.handleUnsubPage))
	api.Handle("POST /u/{token}", http.HandlerFunc(q.handleUnsubPost))
	// The receiving provider posts from its own servers, but a mail client
	// in a browser may post across origins too; the token is the authority.
	api.AllowCrossOrigin("POST /u/{token}")
	api.Admin("POST /api/admin/outbound/suppressions/remove", q.handleSuppressionRemove)
}

// checkUnsub validates the token, then applies the limits: per client and
// globally for invalid tokens, and the global cap of valid page views or
// valid unsubscribes (post). It answers refusals itself; ok is false then.
func (q *Queue) checkUnsub(w http.ResponseWriter, r *http.Request, lang string, post bool) (uid int64, h []byte, ok bool) {
	t := unsubTexts[lang]
	busy := func() {
		w.Header().Set("Retry-After", "60")
		writeUnsubPage(w, http.StatusTooManyRequests, lang, t.busyTitle, t.busy, "")
	}
	var k *unsubKeys
	if k = q.unsubKeys(r.Context()); k != nil {
		uid, h, ok = k.parse(r.PathValue("token"))
	}
	if q.auth != nil && q.api != nil {
		bucket, limit := "outbound:unsub:view", unsubViewLimit
		switch {
		case !ok:
			if _, allowed := q.auth.Take("outbound:unsub:"+auth.ClientKey(q.api.ClientIP(r)), unsubBadLimit); !allowed {
				busy()
				return 0, nil, false
			}
			bucket, limit = "outbound:unsub:bad", unsubBadGlobalLimit
		case post:
			bucket, limit = "outbound:unsub:post", unsubPostLimit
		}
		if _, allowed := q.auth.Take(bucket, limit); !allowed {
			busy()
			return 0, nil, false
		}
	}
	if !ok {
		writeUnsubPage(w, http.StatusNotFound, lang, t.badTitle, t.bad, "")
	}
	return uid, h, ok
}

func (q *Queue) handleUnsubPage(w http.ResponseWriter, r *http.Request) {
	lang := unsubLang(r)
	if _, _, ok := q.checkUnsub(w, r, lang, false); !ok {
		return
	}
	t := unsubTexts[lang]
	form := `<form method="post" action="/u/` + html.EscapeString(r.PathValue("token")) + `"><input type="hidden" name="List-Unsubscribe" value="One-Click">` +
		`<button type="submit">` + html.EscapeString(t.button) + `</button></form>`
	writeUnsubPage(w, http.StatusOK, lang, t.title, t.confirm, form)
}

func (q *Queue) handleUnsubPost(w http.ResponseWriter, r *http.Request) {
	lang := unsubLang(r)
	uid, h, ok := q.checkUnsub(w, r, lang, true)
	if !ok {
		return
	}
	t := unsubTexts[lang]
	ctx := r.Context()
	err := q.st.Write(ctx, func(tx *store.Tx) error {
		added, err := suppress(ctx, tx, uid, h, sourceUnsubscribe, q.now())
		if err != nil || !added {
			return err // a repeated click (or a deleted account) is not another unsubscribe
		}
		return bumpDaily(ctx, tx, q.now(), "unsubscribed", 1)
	})
	if err != nil {
		q.log.Error("one-click unsubscribe failed", "err", err)
		writeUnsubPage(w, http.StatusServiceUnavailable, lang, t.busyTitle, t.failed, "")
		return
	}
	writeUnsubPage(w, http.StatusOK, lang, t.doneTitle, t.done, "")
}

type unsubText struct {
	title, confirm, button, doneTitle, done, badTitle, bad, busyTitle, busy, failed string
}

var unsubTexts = map[string]unsubText{
	"de": {
		title:     "Abmelden",
		confirm:   "Möchtest du keine weiteren Rundschreiben dieses Absenders an diese Adresse erhalten? Ein Klick genügt.",
		button:    "Abmelden",
		doneTitle: "Abgemeldet",
		done:      "Erledigt: Rundschreiben dieses Absenders werden nicht mehr an diese Adresse geschickt.",
		badTitle:  "Link ungültig",
		bad:       "Dieser Abmeldelink ist ungültig oder unvollständig. Bitte kopiere den ganzen Link aus der E-Mail.",
		busyTitle: "Bitte später erneut",
		busy:      "Zu viele Anfragen. Bitte versuche es in einer Minute noch einmal.",
		failed:    "Das hat gerade nicht geklappt. Bitte versuche es gleich noch einmal.",
	},
	"en": {
		title:     "Unsubscribe",
		confirm:   "Don't want any more bulk mail from this sender at this address? One click is enough.",
		button:    "Unsubscribe",
		doneTitle: "Unsubscribed",
		done:      "Done: bulk mail from this sender will no longer be sent to this address.",
		badTitle:  "Invalid link",
		bad:       "This unsubscribe link is invalid or incomplete. Please copy the whole link from the email.",
		busyTitle: "Please try again later",
		busy:      "Too many requests. Please try again in a minute.",
		failed:    "That did not work just now. Please try again in a moment.",
	},
}

// unsubLang picks German or English from Accept-Language (first match).
func unsubLang(r *http.Request) string {
	for _, part := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		tag := strings.ToLower(strings.TrimSpace(strings.SplitN(part, ";", 2)[0]))
		switch {
		case strings.HasPrefix(tag, "de"):
			return "de"
		case strings.HasPrefix(tag, "en"):
			return "en"
		}
	}
	return "de"
}

// writeUnsubPage renders the minimal page: no script, no external resource,
// one inline style block (the app's CSP allows inline styles and posting
// to our own origin), light and dark like the web app.
func writeUnsubPage(w http.ResponseWriter, status int, lang, title, text, form string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html>
<html lang="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><title>%s · Uplance Mail</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<style>
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--text:#16181d;--muted:#5d6472;--accent:#2f5bea;--line:#e3e6eb}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--card:#171a21;--text:#e8eaef;--muted:#9aa2b1;--accent:#7b9bff;--line:#262a33}}
*{box-sizing:border-box}html,body{margin:0;height:100%%}
body{background:var(--bg);color:var(--text);font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;display:flex;align-items:center;justify-content:center;padding:16px}
main{width:100%%;max-width:420px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:28px 24px;text-align:center}
h1{font-size:1.35rem;margin:0 0 .5rem}p{margin:0 0 1.25rem;color:var(--muted)}
button{font:inherit;font-weight:600;color:#fff;background:var(--accent);border:0;border-radius:10px;padding:.7rem 1.6rem;cursor:pointer;width:100%%}
button:focus-visible{outline:3px solid var(--accent);outline-offset:3px}
small{display:block;margin-top:1.25rem;color:var(--muted)}
</style></head><body><main><h1>%s</h1><p>%s</p>%s<small>Uplance Mail</small></main></body></html>
`, lang, html.EscapeString(title), html.EscapeString(title), html.EscapeString(text), form)
}
