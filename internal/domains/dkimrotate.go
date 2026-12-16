package domains

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/dkimkeys"
	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/notices"
	"uplancemail/internal/store"
)

// DKIM key rotation.
//
// The key outbound signs with is the core domains row (dkim_selector,
// dkim_private_key). Rotation never touches it before DNS shows the new
// key:
//
//	start     POST   /api/domains/{id}/dkim/rotate   {ed25519} a new RSA-2048 key (and optionally an
//	                                                 Ed25519 key) under new selectors, state "pending"
//	publish   the owner adds <selector>._domainkey.<domain> TXT (GET /api/domains/{id}/dkim shows it)
//	verify    POST   /api/domains/{id}/dkim/verify   look the records up (also done by the background
//	                                                 re-check); never switches anything
//	activate  POST   /api/domains/{id}/dkim/activate looks every pending record up again and only if
//	                                                 all are published: the core row gets the new RSA
//	                                                 key (outbound signs with it from the next message),
//	                                                 the previous keys become "retiring"
//	grace     retiring keys stay published (and listed on the DNS page) until retire_after
//	                                                 (default 7 days), then the background job marks
//	                                                 them "retired" and the UI says the record can go
//	cancel    DELETE /api/domains/{id}/dkim/pending  drops pending keys (nothing else changes)
//
// Owners of user domains and global admins (any domain, platform domains
// included) may start, verify, activate and cancel; domain administrators
// see the state. With Ed25519 the rotation's key set has two keys and
// outbound adds an Ed25519 signature (RFC 8463, mailsec.ExtraSigningKeys)
// next to the RSA one; a later rotation without Ed25519 retires the Ed25519
// key. Keys imported from Poste.io keep working: a record without "v=DKIM1"
// (or k=) counts as published when its p= matches, and such keys are adopted
// as the active key (activation date estimated) the first time the domain's
// keys are looked at.
//
// Every active key older than the configured age (SecuritySettings, default
// 12 months) is reminded about: a banner on the domain's DNS page, and an
// admin alert (EventDKIMRotationDue, via internal/notify) at most every 30
// days. Nothing switches automatically.

// Key states and algorithms (domains_dkim_keys).
const (
	KeyPending  = "pending"
	KeyActive   = "active"
	KeyRetiring = "retiring"
	KeyRetired  = "retired"

	AlgRSA     = "rsa"
	AlgEd25519 = "ed25519"
)

// EventDKIMRotationDue is published to every admin when platform domains'
// keys reached the rotation age (Data: dkimDueData).
const EventDKIMRotationDue events.Type = "domains.dkim_rotation_due"

// remindEvery is the minimum time between two reminders about one key.
const remindEvery = 30 * 24 * time.Hour

type dkimKey struct {
	ID          int64
	DomainID    int64
	Selector    string
	Algorithm   string
	State       string
	PrivateKey  string
	PublicTXT   string
	CreatedAt   time.Time
	CreatedBy   int64
	CheckedAt   time.Time
	VerifiedAt  time.Time
	Problem     string
	ActivatedAt time.Time
	RetireAfter time.Time
	RetiredAt   time.Time
	RemindedAt  time.Time
}

func msOrZero(ms int64) time.Time {
	if ms <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func unixMS(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

const dkimCols = `id, domain_id, selector, algorithm, state, private_key, public_txt, created_at, created_by, checked_at,
	verified_at, problem, activated_at, retire_after, retired_at, reminded_at`

type rowScanner interface{ Scan(...any) error }

func scanDKIMKey(r rowScanner) (*dkimKey, error) {
	var k dkimKey
	var created, checked, verified, activated, retire, retired, reminded int64
	if err := r.Scan(&k.ID, &k.DomainID, &k.Selector, &k.Algorithm, &k.State, &k.PrivateKey, &k.PublicTXT, &created, &k.CreatedBy,
		&checked, &verified, &k.Problem, &activated, &retire, &retired, &reminded); err != nil {
		return nil, err
	}
	k.CreatedAt, k.CheckedAt, k.VerifiedAt = msOrZero(created), msOrZero(checked), msOrZero(verified)
	k.ActivatedAt, k.RetireAfter, k.RetiredAt, k.RemindedAt = msOrZero(activated), msOrZero(retire), msOrZero(retired), msOrZero(reminded)
	return &k, nil
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func loadDKIMKeys(ctx context.Context, q querier, domainID int64) ([]*dkimKey, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+dkimCols+` FROM domains_dkim_keys WHERE domain_id = ? ORDER BY id`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*dkimKey
	for rows.Next() {
		k, err := scanDKIMKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// generateEd25519 returns a new Ed25519 key, PEM-encoded as PKCS#8 (what
// dkimkeys.Parse and dkimkeys.TXTRecord understand).
func generateEd25519() (string, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// newSelector picks the first free selector "<prefix>YYYYMM", then with a
// suffix b, c, ... (a selector is never reused for another key).
func newSelector(prefix string, now time.Time, taken map[string]bool) string {
	base := prefix + now.UTC().Format("200601")
	if !taken[base] {
		return base
	}
	for c := 'b'; c <= 'z'; c++ {
		if s := base + string(c); !taken[s] {
			return s
		}
	}
	return base + now.UTC().Format("02150405")
}

// guessActiveSince estimates when a key that predates rotation tracking
// started signing: the month in a "umYYYYMM" selector (not before the
// domain row), else verification (user domains get their key then), else
// the domain's creation.
func guessActiveSince(d *store.Domain) time.Time {
	sel := d.DKIMSelector
	if len(sel) >= 8 && strings.HasPrefix(sel, "um") {
		if t, err := time.Parse("200601", sel[2:8]); err == nil {
			if t.Before(d.CreatedAt) {
				return d.CreatedAt.UTC()
			}
			return t.UTC()
		}
	}
	if !d.VerifiedAt.IsZero() {
		return d.VerifiedAt.UTC()
	}
	return d.CreatedAt.UTC()
}

// syncDKIM makes domains_dkim_keys agree with the core row, whose key is
// the active RSA key by definition: an unknown core key is adopted as
// active (keys made before rotation existed, by the importer, the CLI or
// the admin page), a pending key found in the core row (an activation cut
// short) is promoted, and any other active RSA key is demoted to retiring.
// It returns the domain's keys afterwards. Call with s.dkimMu held.
func (s *service) syncDKIM(ctx context.Context, d *store.Domain) ([]*dkimKey, error) {
	keys, err := loadDKIMKeys(ctx, s.st.Reader(), d.ID)
	if err != nil || d.DKIMPrivateKey == "" || d.DKIMSelector == "" {
		return keys, err
	}
	txt, err := dkimkeys.TXTRecord(d.DKIMPrivateKey)
	if err != nil {
		return keys, nil // unusable core key: outbound does not sign with it either
	}
	var cur *dkimKey
	stale := false
	for _, k := range keys {
		switch {
		case k.Algorithm == AlgRSA && k.Selector == d.DKIMSelector:
			cur = k
		case k.Algorithm == AlgRSA && k.State == KeyActive:
			stale = true
		}
	}
	if cur != nil && cur.State == KeyActive && cur.PublicTXT == txt && !stale {
		return keys, nil
	}
	now := s.now()
	_, grace := dkimTiming(ctx, s.st, s.a.Cfg)
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE domains_dkim_keys SET state = 'retiring', retire_after = ?, private_key = ''
			WHERE domain_id = ? AND algorithm = 'rsa' AND state = 'active' AND selector <> ?`,
			now.Add(grace).UnixMilli(), d.ID, d.DKIMSelector); err != nil {
			return err
		}
		if cur == nil {
			_, err := tx.ExecContext(ctx, `INSERT INTO domains_dkim_keys (domain_id, selector, algorithm, state, public_txt, created_at, activated_at)
				VALUES (?, ?, 'rsa', 'active', ?, ?, ?)`, d.ID, d.DKIMSelector, txt, now.UnixMilli(), guessActiveSince(d).UnixMilli())
			return err
		}
		activated := cur.ActivatedAt
		if cur.State != KeyActive || activated.IsZero() || cur.PublicTXT != txt {
			activated = now // promoted, or another key under the same selector
		}
		_, err := tx.ExecContext(ctx, `UPDATE domains_dkim_keys SET state = 'active', public_txt = ?, private_key = '', activated_at = ?,
			retire_after = 0, retired_at = 0 WHERE id = ?`, txt, activated.UnixMilli(), cur.ID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return loadDKIMKeys(ctx, s.st.Reader(), d.ID)
}

// dnsKeyCheck looks the record of k up. ok means the published p= is k's
// key (and, for Ed25519, k=ed25519 is set).
func (s *service) dnsKeyCheck(ctx context.Context, d *store.Domain, k *dkimKey) (ok bool, problem string) {
	host := k.Selector + "._domainkey." + d.Name
	lctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	txt, err := s.dns.LookupTXT(lctx, host)
	if err != nil {
		if errors.Is(err, ErrOffline) {
			return false, "Not checked: DNS lookups are disabled on this server."
		}
		return false, "The DNS lookup of " + host + " failed (" + err.Error() + "). Try again in a minute."
	}
	want := strings.Join(strings.Fields(tagValue(k.PublicTXT, "p")), "")
	seen := false
	for _, t := range txt {
		p := strings.Join(strings.Fields(tagValue(t, "p")), "")
		if p == "" && !strings.Contains(strings.ToLower(t), "v=dkim1") {
			continue
		}
		seen = true
		if p != want {
			continue
		}
		if k.Algorithm == AlgEd25519 && !strings.EqualFold(tagValue(t, "k"), "ed25519") {
			return false, "The record at " + host + " has the key but not k=ed25519; without it receivers read it as RSA. Use the value shown here."
		}
		return true, ""
	}
	if seen {
		return false, "The record at " + host + " holds a different key. Copy the value again, whole: some DNS providers cut long values " +
			"or want them split into 255-character strings."
	}
	return false, "No TXT record at " + host + " yet. Publish it with the value shown here. If you just did, wait a few minutes: " +
		"resolvers may remember the missing record for a while."
}

// verifyPending checks every pending key in DNS and stores the result. It
// reports whether all of them are published (false when there are none).
func (s *service) verifyPending(ctx context.Context, d *store.Domain, keys []*dkimKey) (bool, error) {
	all, n := true, 0
	type res struct {
		id       int64
		ok       bool
		problem  string
		verified time.Time
	}
	var results []res
	now := s.now()
	for _, k := range keys {
		if k.State != KeyPending {
			continue
		}
		n++
		ok, problem := s.dnsKeyCheck(ctx, d, k)
		r := res{id: k.ID, ok: ok, problem: problem}
		if ok {
			r.verified = now
		} else {
			all = false
		}
		k.CheckedAt, k.Problem, k.VerifiedAt = now, problem, r.verified
		results = append(results, r)
	}
	if n == 0 {
		return false, nil
	}
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		for _, r := range results {
			if _, err := tx.ExecContext(ctx, `UPDATE domains_dkim_keys SET checked_at = ?, problem = ?, verified_at = ? WHERE id = ? AND state = 'pending'`,
				now.UnixMilli(), r.problem, unixMS(r.verified), r.id); err != nil {
				return err
			}
		}
		return nil
	})
	return all, err
}

// checkPendingDKIM is the background re-check of a domain's pending keys.
func (s *service) checkPendingDKIM(ctx context.Context, d *store.Domain) {
	s.dkimMu.Lock()
	defer s.dkimMu.Unlock()
	keys, err := loadDKIMKeys(ctx, s.st.Reader(), d.ID)
	if err != nil {
		return
	}
	if _, err := s.verifyPending(ctx, d, keys); err != nil {
		s.a.Log.Warn("domains: dkim: check pending", "domain", d.Name, "err", err)
	}
}

var (
	errNoDKIM         = httpapi.Conflict("no_dkim_key", "The domain has no DKIM key yet; it gets one when it is verified.")
	errRotationExists = httpapi.Conflict("rotation_pending", "A new key is already waiting to be published. Activate or cancel it first.")
	errNoPending      = httpapi.Conflict("no_pending_key", "There is no new key to activate. Start a rotation first.")
)

// startRotation creates the pending key set of a new rotation.
func (s *service) startRotation(ctx context.Context, d *store.Domain, actorID int64, withEd25519 bool) error {
	s.dkimMu.Lock()
	defer s.dkimMu.Unlock()
	if !d.Verified() || d.DKIMPrivateKey == "" {
		return errNoDKIM
	}
	keys, err := s.syncDKIM(ctx, d)
	if err != nil {
		return err
	}
	taken := map[string]bool{d.DKIMSelector: true}
	for _, k := range keys {
		taken[k.Selector] = true
		if k.State == KeyPending {
			return errRotationExists
		}
	}
	now := s.now()
	type newKey struct{ sel, alg, pem, txt string }
	var add []newKey
	rsaPEM, err := dkimkeys.Generate()
	if err != nil {
		return err
	}
	add = append(add, newKey{sel: newSelector("um", now, taken), alg: AlgRSA, pem: rsaPEM})
	if withEd25519 {
		edPEM, err := generateEd25519()
		if err != nil {
			return err
		}
		add = append(add, newKey{sel: newSelector("ed", now, taken), alg: AlgEd25519, pem: edPEM})
	}
	for i := range add {
		if add[i].txt, err = dkimkeys.TXTRecord(add[i].pem); err != nil {
			return err
		}
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		for _, k := range add {
			if _, err := tx.ExecContext(ctx, `INSERT INTO domains_dkim_keys (domain_id, selector, algorithm, state, private_key, public_txt, created_at, created_by)
				VALUES (?, ?, ?, 'pending', ?, ?, ?, ?)`, d.ID, k.sel, k.alg, k.pem, k.txt, now.UnixMilli(), actorID); err != nil {
				return err
			}
		}
		sels := make([]string, 0, len(add))
		for _, k := range add {
			sels = append(sels, k.sel)
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: actorID, Actor: "web", Action: "domain.dkim.rotation_start", Target: d.Name,
			Detail: map[string]any{"selectors": sels, "previous": d.DKIMSelector}})
	})
}

// activateRotation switches signing to the pending keys after checking
// that DNS publishes every one of them. problem is set (and nothing
// changed) when a record is missing.
func (s *service) activateRotation(ctx context.Context, d *store.Domain, actorID int64) (problem string, err error) {
	s.dkimMu.Lock()
	defer s.dkimMu.Unlock()
	keys, err := s.syncDKIM(ctx, d)
	if err != nil {
		return "", err
	}
	var newRSA, newEd *dkimKey
	for _, k := range keys {
		if k.State != KeyPending {
			continue
		}
		switch k.Algorithm {
		case AlgRSA:
			newRSA = k
		case AlgEd25519:
			newEd = k
		}
	}
	if newRSA == nil && newEd == nil {
		return "", errNoPending
	}
	ok, err := s.verifyPending(ctx, d, keys)
	if err != nil {
		return "", err
	}
	if !ok {
		for _, k := range keys {
			if k.State == KeyPending && k.Problem != "" {
				return k.Problem, nil
			}
		}
		return "The new key is not published yet.", nil
	}
	now := s.now()
	_, grace := dkimTiming(ctx, s.st, s.a.Cfg)
	previous := d.DKIMSelector
	if newRSA != nil {
		if _, err := dkimkeys.Parse(newRSA.PrivateKey); err != nil {
			return "", fmt.Errorf("domains: pending DKIM key %s: %w", newRSA.Selector, err)
		}
		// From here on outbound signs with the new key (render.go compares the
		// PEM on every message).
		if err := s.st.SetDomainDKIM(ctx, d.ID, newRSA.Selector, newRSA.PrivateKey); err != nil {
			return "", err
		}
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		// The rotation's key set replaces every active key: RSA only when a new
		// RSA key comes, Ed25519 always (a set without one turns it off).
		q := `UPDATE domains_dkim_keys SET state = 'retiring', retire_after = ?, private_key = '' WHERE domain_id = ? AND state = 'active' AND algorithm = 'ed25519'`
		if newRSA != nil {
			q = `UPDATE domains_dkim_keys SET state = 'retiring', retire_after = ?, private_key = '' WHERE domain_id = ? AND state = 'active'`
		}
		if _, err := tx.ExecContext(ctx, q, now.Add(grace).UnixMilli(), d.ID); err != nil {
			return err
		}
		if newRSA != nil {
			if _, err := tx.ExecContext(ctx, `UPDATE domains_dkim_keys SET state = 'active', private_key = '', activated_at = ? WHERE id = ?`,
				now.UnixMilli(), newRSA.ID); err != nil {
				return err
			}
		}
		if newEd != nil {
			if _, err := tx.ExecContext(ctx, `UPDATE domains_dkim_keys SET state = 'active', activated_at = ? WHERE id = ?`, now.UnixMilli(), newEd.ID); err != nil {
				return err
			}
		}
		detail := map[string]any{"previous": previous, "graceDays": days(grace)}
		if newRSA != nil {
			detail["selector"] = newRSA.Selector
		}
		if newEd != nil {
			detail["ed25519"] = newEd.Selector
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: actorID, Actor: "web", Action: "domain.dkim.activate", Target: d.Name, Detail: detail})
	})
	return "", err
}

// cancelRotation drops the pending keys.
func (s *service) cancelRotation(ctx context.Context, d *store.Domain, actorID int64) error {
	s.dkimMu.Lock()
	defer s.dkimMu.Unlock()
	return s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM domains_dkim_keys WHERE domain_id = ? AND state = 'pending'`, d.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errNoPending
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: actorID, Actor: "web", Action: "domain.dkim.rotation_cancel", Target: d.Name})
	})
}

// ---------------------------------------------------------------- background

// dkimLoop runs dkimMaintain shortly after start and then every hour.
func (s *service) dkimLoop(ctx context.Context) {
	t := time.NewTimer(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.dkimMaintain(ctx)
		t.Reset(time.Hour)
	}
}

// dkimOwnerDue is a user domain's key due for rotation, for its owner.
type dkimOwnerDue struct {
	userID, keyID int64
	domain        string
	since         time.Time
}

// dkimDue is one key in an EventDKIMRotationDue alert.
type dkimDue struct {
	DomainID int64     `json:"domainId"`
	Domain   string    `json:"domain"`
	Selector string    `json:"selector"`
	Since    time.Time `json:"since"`
}

type dkimDueData struct {
	Domains     []dkimDue `json:"domains"`     // platform domains
	UserDomains int       `json:"userDomains"` // user domains due as well (their owners see a banner)
	MaxAgeDays  int       `json:"maxAgeDays"`
}

// dkimMaintain retires keys whose grace period is over and reminds admins
// about platform domains whose active key is older than the rotation age.
func (s *service) dkimMaintain(ctx context.Context) {
	now := s.now()
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE domains_dkim_keys SET state = 'retired', retired_at = ?, private_key = ''
			WHERE state = 'retiring' AND retire_after > 0 AND retire_after <= ?`, now.UnixMilli(), now.UnixMilli()); err != nil {
			return err
		}
		// History is kept for a year after retirement.
		_, err := tx.ExecContext(ctx, `DELETE FROM domains_dkim_keys WHERE state = 'retired' AND retired_at > 0 AND retired_at < ?`,
			now.Add(-400*24*time.Hour).UnixMilli())
		return err
	})
	if err != nil {
		if ctx.Err() == nil {
			s.a.Log.Warn("domains: dkim maintenance", "err", err)
		}
		return
	}
	list, err := s.st.ListDomains(ctx, 0)
	if err != nil {
		return
	}
	maxAge, _ := dkimTiming(ctx, s.st, s.a.Cfg)
	data := dkimDueData{Domains: []dkimDue{}, MaxAgeDays: days(maxAge)}
	var remind []int64
	var owners []dkimOwnerDue // user domains: their owners get a notice
	for _, d := range list {
		if ctx.Err() != nil {
			return
		}
		if !d.Verified() || d.DKIMPrivateKey == "" {
			continue
		}
		s.dkimMu.Lock()
		keys, err := s.syncDKIM(ctx, d)
		s.dkimMu.Unlock()
		if err != nil {
			continue
		}
		active, pending := activeRSA(keys), false
		for _, k := range keys {
			pending = pending || k.State == KeyPending
		}
		if active == nil || pending || now.Sub(active.ActivatedAt) < maxAge ||
			(!active.RemindedAt.IsZero() && now.Sub(active.RemindedAt) < remindEvery) {
			continue
		}
		remind = append(remind, active.ID)
		if d.Kind == store.DomainPlatform {
			data.Domains = append(data.Domains, dkimDue{DomainID: d.ID, Domain: d.Name, Selector: active.Selector, Since: active.ActivatedAt})
		} else {
			data.UserDomains++
			if d.OwnerUserID > 0 {
				owners = append(owners, dkimOwnerDue{userID: d.OwnerUserID, keyID: active.ID, domain: d.Name, since: active.ActivatedAt})
			}
		}
	}
	if len(remind) == 0 {
		return
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		for _, id := range remind {
			if _, err := tx.ExecContext(ctx, `UPDATE domains_dkim_keys SET reminded_at = ? WHERE id = ?`, now.UnixMilli(), id); err != nil {
				return err
			}
		}
		// The owner of a user domain gets a notice with the steps (as
		// often as the banner's reminder: every remindEvery per key).
		for _, o := range owners {
			if _, err := notices.Add(ctx, tx, notices.Notice{UserID: o.userID, Kind: notices.KindDKIMRotationDue,
				Ref:   "dkim:" + strconv.FormatInt(o.keyID, 10),
				Facts: notices.Facts{Domain: o.domain, Since: o.since, MaxAgeDays: data.MaxAgeDays}}); err != nil {
				return err
			}
		}
		if len(data.Domains) == 0 && data.UserDomains == 0 {
			return nil
		}
		admins, err := tx.QueryContext(ctx, `SELECT id FROM users WHERE is_admin = 1 AND status = 'active'`)
		if err != nil {
			return err
		}
		defer admins.Close()
		for admins.Next() {
			var id int64
			if err := admins.Scan(&id); err != nil {
				return err
			}
			tx.Emit(events.Event{Type: EventDKIMRotationDue, UserID: id, Data: data})
		}
		return admins.Err()
	})
	if err != nil && ctx.Err() == nil {
		s.a.Log.Warn("domains: dkim reminder", "err", err)
	}
	s.a.Log.Info("domains: DKIM keys due for rotation", "platform", len(data.Domains), "user", data.UserDomains)
}

func activeRSA(keys []*dkimKey) *dkimKey {
	for _, k := range keys {
		if k.State == KeyActive && k.Algorithm == AlgRSA {
			return k
		}
	}
	return nil
}

// ---------------------------------------------------------------- HTTP

// DKIMKeyDTO is one key of GET /api/domains/{id}/dkim.
type DKIMKeyDTO struct {
	ID          int64      `json:"id"`
	Selector    string     `json:"selector"`
	Algorithm   string     `json:"algorithm"` // rsa | ed25519
	State       string     `json:"state"`     // pending | active | retiring | retired
	Host        string     `json:"host"`      // <selector>._domainkey.<domain>
	Value       string     `json:"value"`     // the TXT value
	CreatedAt   time.Time  `json:"createdAt"`
	CheckedAt   *time.Time `json:"checkedAt"`  // pending: last DNS check
	VerifiedAt  *time.Time `json:"verifiedAt"` // pending: when DNS showed it (nil = not seen)
	Problem     string     `json:"problem"`
	ActivatedAt *time.Time `json:"activatedAt"`
	RetireAfter *time.Time `json:"retireAfter"` // retiring: the record may be removed after this
	RetiredAt   *time.Time `json:"retiredAt"`
}

// DKIMStatusDTO is GET /api/domains/{id}/dkim (and the answer of every rotation step).
type DKIMStatusDTO struct {
	Domain string `json:"domain"`
	// Stage: "none" (no key yet), "idle", "pending" (new keys not yet seen
	// in DNS), "ready" (all new keys published: activate).
	Stage       string       `json:"stage"`
	Keys        []DKIMKeyDTO `json:"keys"` // active, pending, retiring, then retired (newest first)
	ActiveSince *time.Time   `json:"activeSince"`
	// ActiveSinceEstimated: the key predates rotation tracking (made at
	// verification, by the CLI or imported from Poste.io); its start is a guess.
	ActiveSinceEstimated bool   `json:"activeSinceEstimated"`
	AgeDays              int    `json:"ageDays"`
	RotationDue          bool   `json:"rotationDue"`
	MaxAgeDays           int    `json:"maxAgeDays"`
	GraceDays            int    `json:"graceDays"`
	Ed25519              bool   `json:"ed25519"`   // an Ed25519 key signs next to RSA
	CanManage            bool   `json:"canManage"` // the caller may start, verify, activate and cancel
	Problem              string `json:"problem"`   // activate: why it did not switch
}

var stateOrder = map[string]int{KeyActive: 0, KeyPending: 1, KeyRetiring: 2, KeyRetired: 3}

func (s *service) dkimDTO(ctx context.Context, d *store.Domain, keys []*dkimKey, canManage bool) DKIMStatusDTO {
	maxAge, grace := dkimTiming(ctx, s.st, s.a.Cfg)
	out := DKIMStatusDTO{Domain: d.Name, Stage: "none", Keys: []DKIMKeyDTO{}, MaxAgeDays: days(maxAge), GraceDays: days(grace), CanManage: canManage}
	if d.Verified() && d.DKIMPrivateKey != "" {
		out.Stage = "idle"
	}
	pending, ready := 0, true
	retired := 0
	for i := len(keys) - 1; i >= 0; i-- { // newest first within a state
		k := keys[i]
		if k.State == KeyRetired {
			if retired++; retired > 5 {
				continue
			}
		}
		out.Keys = append(out.Keys, DKIMKeyDTO{ID: k.ID, Selector: k.Selector, Algorithm: k.Algorithm, State: k.State,
			Host: k.Selector + "._domainkey." + d.Name, Value: k.PublicTXT, CreatedAt: k.CreatedAt.UTC(), CheckedAt: tptr(k.CheckedAt),
			VerifiedAt: tptr(k.VerifiedAt), Problem: k.Problem, ActivatedAt: tptr(k.ActivatedAt), RetireAfter: tptr(k.RetireAfter),
			RetiredAt: tptr(k.RetiredAt)})
		switch {
		case k.State == KeyPending:
			pending++
			ready = ready && !k.VerifiedAt.IsZero()
		case k.State == KeyActive && k.Algorithm == AlgEd25519:
			out.Ed25519 = true
		}
	}
	// Stable order: by state, then newest first.
	sortKeys(out.Keys)
	if pending > 0 {
		out.Stage = "pending"
		if ready {
			out.Stage = "ready"
		}
	}
	if a := activeRSA(keys); a != nil {
		out.ActiveSince = tptr(a.ActivatedAt)
		out.ActiveSinceEstimated = a.CreatedBy == 0
		age := s.now().Sub(a.ActivatedAt)
		out.AgeDays = days(age)
		out.RotationDue = age >= maxAge
	}
	return out
}

func sortKeys(ks []DKIMKeyDTO) {
	for i := 1; i < len(ks); i++ {
		for j := i; j > 0 && stateOrder[ks[j].State] < stateOrder[ks[j-1].State]; j-- {
			ks[j], ks[j-1] = ks[j-1], ks[j]
		}
	}
}

// dkimAccess resolves {id}: manage=true for the rotation steps (owner or
// global admin), false for viewing (domain administrators too).
func (s *service) dkimAccess(r *http.Request, manage bool) (*access, error) {
	acc, err := s.resolve(r, false, !manage)
	if err != nil {
		return nil, err
	}
	return acc, nil
}

func (s *service) writeDKIM(w http.ResponseWriter, r *http.Request, acc *access, status int, problem string) error {
	ctx := r.Context()
	d, err := s.st.DomainByID(ctx, acc.d.ID)
	if err != nil {
		return err
	}
	s.dkimMu.Lock()
	keys, err := s.syncDKIM(ctx, d)
	s.dkimMu.Unlock()
	if err != nil {
		return err
	}
	dto := s.dkimDTO(ctx, d, keys, !acc.delegated())
	dto.Problem = problem
	httpapi.JSON(w, status, dto)
	return nil
}

func (s *service) dkimStatus(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.dkimAccess(r, false)
	if err != nil {
		return err
	}
	return s.writeDKIM(w, r, acc, http.StatusOK, "")
}

func (s *service) dkimRotate(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.dkimAccess(r, true)
	if err != nil {
		return err
	}
	var in struct {
		Ed25519 bool `json:"ed25519"`
	}
	if r.ContentLength != 0 {
		if err := httpapi.Decode(w, r, &in); err != nil {
			return err
		}
	}
	if err := s.startRotation(r.Context(), acc.d, acc.u.ID, in.Ed25519); err != nil {
		return err
	}
	return s.writeDKIM(w, r, acc, http.StatusCreated, "")
}

func (s *service) dkimVerify(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.dkimAccess(r, true)
	if err != nil {
		return err
	}
	s.dkimMu.Lock()
	keys, err := loadDKIMKeys(r.Context(), s.st.Reader(), acc.d.ID)
	if err == nil {
		_, err = s.verifyPending(r.Context(), acc.d, keys)
	}
	s.dkimMu.Unlock()
	if err != nil {
		return err
	}
	return s.writeDKIM(w, r, acc, http.StatusOK, "")
}

func (s *service) dkimActivate(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.dkimAccess(r, true)
	if err != nil {
		return err
	}
	problem, err := s.activateRotation(r.Context(), acc.d, acc.u.ID)
	if err != nil {
		return err
	}
	if problem != "" {
		return &httpapi.Error{Status: http.StatusConflict, Code: "dkim_not_published",
			Message: "Signing still uses the current key. " + problem}
	}
	return s.writeDKIM(w, r, acc, http.StatusOK, "")
}

func (s *service) dkimCancel(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.dkimAccess(r, true)
	if err != nil {
		return err
	}
	if err := s.cancelRotation(r.Context(), acc.d, acc.u.ID); err != nil {
		return err
	}
	return s.writeDKIM(w, r, acc, http.StatusOK, "")
}

// dnsDKIMKeys returns the keys besides the core one that belong on the DNS
// page: active Ed25519, pending and retiring keys (read only, no sync).
func (s *service) dnsDKIMKeys(ctx context.Context, d *store.Domain) []*dkimKey {
	if isClaim(d) {
		return nil
	}
	keys, err := loadDKIMKeys(ctx, s.st.Reader(), d.ID)
	if err != nil {
		return nil
	}
	var out []*dkimKey
	for _, k := range keys {
		switch {
		case k.State == KeyActive && k.Algorithm == AlgEd25519, k.State == KeyPending, k.State == KeyRetiring:
			out = append(out, k)
		}
	}
	return out
}
