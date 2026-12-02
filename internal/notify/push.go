package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/SherClockHolmes/webpush-go"

	"uplancemail/internal/events"
	"uplancemail/internal/netsafe"
	"uplancemail/internal/store"
)

const vapidKey = "notify.vapid"

type vapidKeys struct {
	PublicKey  string `json:"publicKey"`
	PrivateKey string `json:"privateKey"`
}

// ensureVAPID loads the key pair, generating and storing it on first use.
func (s *service) ensureVAPID(ctx context.Context) error {
	s.vapidMu.Lock()
	defer s.vapidMu.Unlock()
	if s.vapid.PublicKey != "" {
		return nil
	}
	if v, ok, err := s.st.GetSetting(ctx, vapidKey); err != nil {
		return err
	} else if ok {
		var k vapidKeys
		if err := json.Unmarshal([]byte(v), &k); err == nil && k.PublicKey != "" && k.PrivateKey != "" {
			s.vapid = k
			return nil
		}
	}
	priv, pub, err := webpush.GenerateVAPIDKeys()
	if err != nil {
		return err
	}
	k := vapidKeys{PublicKey: pub, PrivateKey: priv}
	raw, _ := json.Marshal(k)
	if err := s.st.SetSetting(ctx, vapidKey, string(raw)); err != nil {
		return err
	}
	s.vapid = k
	s.log.Info("generated web push VAPID keys")
	return nil
}

func (s *service) vapidPair(ctx context.Context) (vapidKeys, error) {
	s.vapidMu.RLock()
	k := s.vapid
	s.vapidMu.RUnlock()
	if k.PublicKey != "" {
		return k, nil
	}
	if err := s.ensureVAPID(ctx); err != nil {
		return vapidKeys{}, err
	}
	s.vapidMu.RLock()
	defer s.vapidMu.RUnlock()
	return s.vapid, nil
}

// pushAvailable reports whether pushes can leave this server.
func (s *service) pushAvailable() bool {
	return s.hooks.pushClient != nil || !s.a.Cfg.Offline()
}

// ---------------------------------------------------------------- preferences

// Prefs are a user's notification preferences.
type Prefs struct {
	Privacy string `json:"privacy"` // "full" (sender + subject) or "private" ("New message")
	Mail    bool   `json:"mail"`
	Alerts  bool   `json:"alerts"`
}

func (s *service) prefs(ctx context.Context, userID int64) (Prefs, error) {
	p := Prefs{Privacy: "full", Mail: true, Alerts: true}
	err := s.st.Reader().QueryRowContext(ctx, `SELECT privacy, mail, alerts FROM notify_prefs WHERE user_id = ?`, userID).
		Scan(&p.Privacy, &p.Mail, &p.Alerts)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return p, err
}

// ---------------------------------------------------------------- subscriptions

type pushSub struct {
	ID         int64
	UserID     int64
	Endpoint   string
	P256dh     string
	Auth       string
	Label      string
	CreatedAt  time.Time
	LastUsedAt time.Time
}

const subCols = `id, user_id, endpoint, p256dh, auth, label, created_at, last_used_at`

func scanSubs(rows *sql.Rows) ([]pushSub, error) {
	defer rows.Close()
	var out []pushSub
	for rows.Next() {
		var p pushSub
		var c, l int64
		if err := rows.Scan(&p.ID, &p.UserID, &p.Endpoint, &p.P256dh, &p.Auth, &p.Label, &c, &l); err != nil {
			return nil, err
		}
		p.CreatedAt = time.UnixMilli(c)
		if l > 0 {
			p.LastUsedAt = time.UnixMilli(l)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// userSubs lists the user's devices whose web session is still alive (a
// subscription ends with its session, migrations/0002; one whose session
// only expired waits for the prune). Rows from before subscriptions had a
// session have none, until the next auth epoch bump deletes them.
func (s *service) userSubs(ctx context.Context, userID int64) ([]pushSub, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT `+subCols+` FROM notify_push_subs WHERE user_id = ?
		AND (session_id = '' OR EXISTS (SELECT 1 FROM sessions WHERE sessions.id = notify_push_subs.session_id AND sessions.expires_at > ?))
		ORDER BY id`, userID, s.now().UnixMilli())
	if err != nil {
		return nil, err
	}
	return scanSubs(rows)
}

const maxDevices = 20

// validateSubscription checks what a browser handed us before we ever POST to it.
func (s *service) validateSubscription(endpoint, p256dh, auth string) map[string]string {
	bad := map[string]string{}
	u, err := url.Parse(endpoint)
	switch {
	case err != nil || u.Host == "" || len(endpoint) > 2048 || u.User != nil:
		bad["endpoint"] = "Not a push endpoint URL."
	case u.Scheme != "https" && !(s.hooks.pushClient != nil && u.Scheme == "http"):
		bad["endpoint"] = "The push endpoint must use https."
	case s.hooks.pushClient == nil && (u.Port() != "" && u.Port() != "443" || isIPLiteral(u.Hostname())):
		// Push services are named hosts on port 443; anything else only
		// lets a user aim our POSTs at arbitrary ports and addresses.
		bad["endpoint"] = "Not a push service URL."
	}
	if b, err := decodeB64(p256dh); err != nil || len(b) != 65 || b[0] != 4 {
		bad["keys.p256dh"] = "Not a P-256 public key."
	}
	if b, err := decodeB64(auth); err != nil || len(b) < 16 || len(b) > 32 {
		bad["keys.auth"] = "Not a push auth secret."
	}
	return bad
}

func isIPLiteral(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

func decodeB64(v string) ([]byte, error) {
	v = strings.TrimRight(strings.TrimSpace(v), "=")
	if b, err := base64.RawURLEncoding.DecodeString(v); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(v)
}

// ---------------------------------------------------------------- sending

// pushPayload is what sw.js receives.
type pushPayload struct {
	Title string `json:"title"`
	Body  string `json:"body,omitempty"`
	URL   string `json:"url"`
	Tag   string `json:"tag,omitempty"`
	Kind  string `json:"kind"` // "mail", "alert", "test"
	// Acct names the account the push is for, as an opaque tag (accountTag):
	// sw.js opens the click in the browser slot holding that account, or the
	// sign-in page when none does (docs/ARCHITECTURE.md 5i).
	Acct string `json:"acct,omitempty"`
}

// accountTag is an account's opaque tag in push payloads and in GET
// /api/auth/accounts ("pushTag"): HMAC-SHA256 of the user id under a key
// derived from the instance's VAPID private key, 96 bits. It does not
// reveal the id or the address; it only lets the browser that is signed in
// to the account recognise it. The payload is encrypted for the browser
// (RFC 8291, aes128gcm), so the push service sees none of it.
func accountTag(k vapidKeys, userID int64) string {
	if k.PrivateKey == "" {
		return ""
	}
	m := hmac.New(sha256.New, []byte("uplance/push-account/v1|"+k.PrivateKey))
	m.Write([]byte(strconv.FormatInt(userID, 10)))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:12])
}

// accountTagFor is accountTag with the instance's keys ("" without them).
func (s *service) accountTagFor(ctx context.Context, userID int64) string {
	keys, err := s.vapidPair(ctx)
	if err != nil {
		return ""
	}
	return accountTag(keys, userID)
}

type pushJob struct {
	userID  int64
	payload pushPayload
	urgency webpush.Urgency
	done    chan pushResult // optional
}

type pushResult struct{ Sent, Failed, Removed int }

// The endpoints are chosen by the user, and one that answers slowly holds a
// worker until devicePushTimeout: a user's devices are pushed to in
// parallel, several workers run, and one user has at most maxUserJobs jobs
// queued or running, so that nobody can keep everyone else's pushes waiting
// or fill the queue (it used to be one worker, 20 s per device, in turn).
const (
	pushWorkers       = 4
	maxUserJobs       = 2
	devicePushTimeout = 10 * time.Second
)

// enqueue hands a push to the workers without blocking the caller.
func (s *service) enqueue(j pushJob) {
	if !s.pushAvailable() || !s.takeJob(j.userID) {
		if j.done != nil {
			j.done <- pushResult{}
		}
		return
	}
	select {
	case s.pushQ <- j:
	default:
		s.doneJob(j.userID)
		s.log.Warn("push queue full, dropping notification", "user", j.userID)
		if j.done != nil {
			j.done <- pushResult{}
		}
	}
}

// takeJob counts a job of userID, unless maxUserJobs are queued or running.
func (s *service) takeJob(userID int64) bool {
	s.pushMu.Lock()
	defer s.pushMu.Unlock()
	if s.pushing[userID] >= maxUserJobs {
		return false
	}
	s.pushing[userID]++
	return true
}

func (s *service) doneJob(userID int64) {
	s.pushMu.Lock()
	defer s.pushMu.Unlock()
	if s.pushing[userID]--; s.pushing[userID] <= 0 {
		delete(s.pushing, userID)
	}
}

func (s *service) pushWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-s.pushQ:
			r := s.sendUser(ctx, j)
			s.doneJob(j.userID)
			if j.done != nil {
				j.done <- r
			}
		}
	}
}

// sendUser pushes to every device of a user; 404/410 remove the device.
func (s *service) sendUser(ctx context.Context, j pushJob) pushResult {
	var res pushResult
	subs, err := s.userSubs(ctx, j.userID)
	if err != nil || len(subs) == 0 {
		return res
	}
	keys, err := s.vapidPair(ctx)
	if err != nil {
		s.log.Warn("no VAPID keys", "err", err)
		return res
	}
	j.payload.Acct = accountTag(keys, j.userID)
	if s.hooks.observe != nil {
		s.hooks.observe(j.userID, j.payload)
	}
	msg, _ := json.Marshal(j.payload)
	client := s.hooks.pushClient
	if client == nil {
		client = safeClient
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, sub := range subs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := s.sendDevice(ctx, client, keys, msg, j.urgency, sub)
			mu.Lock()
			res.Sent, res.Failed, res.Removed = res.Sent+r.Sent, res.Failed+r.Failed, res.Removed+r.Removed
			mu.Unlock()
		}()
	}
	wg.Wait()
	return res
}

// pushSubjectFor is the VAPID contact sent to push services:
// UPLANCEMAIL_NOTIFY_PUSH_SUBJECT, else postmaster@ the domain system mail
// comes from (senderDomain).
func (s *service) pushSubjectFor(ctx context.Context) string {
	if s.pushSubject != "" {
		return s.pushSubject
	}
	return "postmaster@" + s.senderDomain(ctx)
}

// sendDevice pushes to one device; 404/410 remove it.
func (s *service) sendDevice(ctx context.Context, client webpush.HTTPClient, keys vapidKeys, msg []byte, urgency webpush.Urgency, sub pushSub) pushResult {
	var res pushResult
	sctx, cancel := context.WithTimeout(ctx, devicePushTimeout)
	// A copy per device: the library pads the message by writing past its
	// length (bytes.NewBuffer(message)), into the spare capacity the
	// devices sent to at the same time would share.
	resp, err := webpush.SendNotificationWithContext(sctx, bytes.Clone(msg), &webpush.Subscription{Endpoint: sub.Endpoint,
		Keys: webpush.Keys{P256dh: sub.P256dh, Auth: sub.Auth}}, &webpush.Options{
		HTTPClient: client, Subscriber: s.pushSubjectFor(ctx), TTL: 24 * 60 * 60, Urgency: urgency,
		VAPIDPublicKey: keys.PublicKey, VAPIDPrivateKey: keys.PrivateKey})
	status := 0
	if resp != nil {
		status = resp.StatusCode
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
	}
	cancel()
	now := s.now().UnixMilli()
	switch {
	case err == nil && status >= 200 && status < 300:
		res.Sent++
		_ = s.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE notify_push_subs SET last_used_at = ?, failures = 0 WHERE id = ?`, now, sub.ID)
			return err
		})
	case status == http.StatusGone || status == http.StatusNotFound:
		res.Removed++
		_ = s.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM notify_push_subs WHERE id = ?`, sub.ID)
			return err
		})
		s.log.Info("push subscription expired, removed", "user", sub.UserID, "device", sub.ID)
	default:
		res.Failed++
		// Give up on a device after many consecutive failures.
		_ = s.st.Write(ctx, func(tx *store.Tx) error {
			if _, err := tx.ExecContext(ctx, `UPDATE notify_push_subs SET failures = failures + 1 WHERE id = ?`, sub.ID); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `DELETE FROM notify_push_subs WHERE id = ? AND failures >= 50`, sub.ID)
			return err
		})
		s.log.Warn("push failed", "user", sub.UserID, "device", sub.ID, "status", status, "err", err)
	}
	return res
}

// pushAdmins sends an alert to every admin who wants alert pushes.
func (s *service) pushAdmins(ctx context.Context, al Alert, severity string) {
	ids, err := s.adminIDs(ctx)
	if err != nil {
		return
	}
	urg := webpush.UrgencyNormal
	if severity == Critical {
		urg = webpush.UrgencyHigh
	}
	for _, id := range ids {
		p, err := s.prefs(ctx, id)
		if err != nil || !p.Alerts {
			continue
		}
		pl := pushPayload{Title: al.Title, Body: al.Body, URL: or(al.Link, "/admin/notifications"), Tag: "alert-" + al.Kind, Kind: "alert"}
		if p.Privacy == "private" {
			pl.Title, pl.Body, pl.URL = "Server alert", "", "/admin/notifications"
		}
		if len(pl.Body) > 300 {
			pl.Body = pl.Body[:300] + "…"
		}
		s.enqueue(pushJob{userID: id, payload: pl, urgency: urg})
	}
}

// onMessageAdded pushes new, unseen INBOX mail to its owner's devices.
func (s *service) onMessageAdded(ctx context.Context, ev events.Event) {
	if ev.UserID == 0 || ev.MessageID == 0 || !s.pushAvailable() {
		return
	}
	var n int
	if err := s.st.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM notify_push_subs WHERE user_id = ?`, ev.UserID).Scan(&n); err != nil || n == 0 {
		return
	}
	var special, subject, fromName, fromAddr string
	var flags, internal int64
	err := s.st.Reader().QueryRowContext(ctx, `SELECT b.special_use, m.subject, m.from_name, m.from_addr, m.flags, m.internal_date
		FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id WHERE m.id = ? AND m.user_id = ?`, ev.MessageID, ev.UserID).
		Scan(&special, &subject, &fromName, &fromAddr, &flags, &internal)
	// Only fresh unseen mail in the INBOX: not Junk, not a client's APPEND
	// of an old message, not a message moved back from another folder.
	if err != nil || special != "inbox" || flags&1 != 0 || s.now().Sub(time.UnixMilli(internal)) > 15*time.Minute {
		return
	}
	if a, ok := ev.Data.(*store.SealedAdded); ok && subject == "" {
		subject = a.Subject() // sealed: the column is empty, delivery passed it in memory
	}
	p, err := s.prefs(ctx, ev.UserID)
	if err != nil || !p.Mail {
		return
	}
	pl := pushPayload{Title: "New message", URL: fmt.Sprintf("/mail/inbox/%d", ev.MessageID), Tag: fmt.Sprintf("mail-%d", ev.MessageID), Kind: "mail"}
	if p.Privacy != "private" {
		pl.Title = or(strings.TrimSpace(fromName), or(fromAddr, "New message"))
		pl.Body = or(strings.TrimSpace(subject), "(no subject)")
		if len(pl.Body) > 200 {
			pl.Body = pl.Body[:200] + "…"
		}
	}
	s.enqueue(pushJob{userID: ev.UserID, payload: pl, urgency: webpush.UrgencyNormal})
}

// ---------------------------------------------------------------- network safety

// safeClient talks to push services only: no redirects, no connections to
// loopback, private or otherwise non-global addresses (the endpoint URL
// comes from the browser).
var safeClient = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, Control: refuseNonGlobal}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second, MaxIdleConnsPerHost: 4,
		IdleConnTimeout: 90 * time.Second, ForceAttemptHTTP2: true,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func refuseNonGlobal(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !isGlobal(ap.Addr()) {
		return fmt.Errorf("notify: refusing to connect to non-global address %s", ap.Addr())
	}
	return nil
}

// isGlobal: the shared list in internal/netsafe.
func isGlobal(a netip.Addr) bool { return netsafe.IsPublic(a) }
