package referral

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/store"
)

// Referral states (referral_referrals.status).
const (
	StatusPending   = "pending"
	StatusQualified = "qualified"
	StatusRefused   = "refused"
	StatusRevoked   = "revoked"
)

// Reasons of a refusal or revocation (referral_referrals.reason).
const (
	ReasonSameBrowser     = "same_browser"  // signed up in a browser signed in to the referrer
	ReasonSameRecovery    = "same_recovery" // the referrer's recovery address
	ReasonRate            = "rate"          // too many sign-ups for one referrer
	ReasonExpired         = "expired"       // never qualified in time
	ReasonDeleted         = "deleted"       // the new account was deleted while pending
	ReasonReferrerDeleted = "referrer_deleted"
	ReasonBlocked         = "blocked"        // the referrer was taken out of the program
	ReasonSuspended       = "suspended"      // the new account was suspended after qualifying
	ReasonAdmin           = "admin"          // revoked by an administrator
	ReasonDomainMailbox   = "domain_mailbox" // a domain owner's mailbox (no part in the program)
)

// Settings are the program's instance settings with their defaults.
type Settings struct {
	Enabled        bool
	ReferrerBytes  int64
	ReferredBytes  int64
	ReferrerCap    int64
	QualifyDays    int
	PerReferrerDay int
}

// LoadSettings reads the settings; an unset or unreadable one is its default.
func LoadSettings(ctx context.Context, st *store.Store) Settings {
	num := func(key string, def int64) int64 {
		v, ok, err := st.GetSetting(ctx, key)
		if err != nil || !ok {
			return def
		}
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || n < 0 {
			return def
		}
		return n
	}
	on, ok, err := st.GetSetting(ctx, SettingEnabled)
	return Settings{
		Enabled:        err == nil && (!ok || strings.TrimSpace(on) != "0"),
		ReferrerBytes:  num(SettingReferrerBytes, DefaultReferrerBytes),
		ReferredBytes:  num(SettingReferredBytes, DefaultReferredBytes),
		ReferrerCap:    num(SettingReferrerCap, DefaultReferrerCap),
		QualifyDays:    int(num(SettingQualifyDays, DefaultQualifyDays)),
		PerReferrerDay: int(num(SettingPerReferrerDay, DefaultPerReferrerDay)),
	}
}

func (s Settings) qualifyAge() time.Duration { return time.Duration(s.QualifyDays) * 24 * time.Hour }

// ---------------------------------------------------------------- codes

// codeAlphabet has no characters that are easy to mix up (0/O, 1/I/L, U/V).
const codeAlphabet = "23456789ABCDEFGHJKMNPQRSTWXYZ"

// CodeLen is the length of an invite code.
const CodeLen = 8

func newCode() (string, error) {
	b := make([]byte, CodeLen)
	max := big.NewInt(int64(len(codeAlphabet)))
	for i := range b {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b[i] = codeAlphabet[n.Int64()]
	}
	return string(b), nil
}

// NormalizeCode is a code as typed or taken from a link, in its stored form;
// "" when it cannot be a code.
func NormalizeCode(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.NewReplacer("-", "", " ", "").Replace(s)
	if len(s) != CodeLen {
		return ""
	}
	for _, c := range s {
		if !strings.ContainsRune(codeAlphabet, c) {
			return ""
		}
	}
	return s
}

// codeOf is the user's current code, "" when there is none.
func codeOf(ctx context.Context, st *store.Store, userID int64) (string, error) {
	var code string
	err := st.Reader().QueryRowContext(ctx, `SELECT code FROM referral_codes WHERE user_id = ?`, userID).Scan(&code)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return code, err
}

// newUserCode gives the user a new code, replacing the old one.
func newUserCode(ctx context.Context, st *store.Store, userID int64) (string, error) {
	for range 5 {
		code, err := newCode()
		if err != nil {
			return "", err
		}
		err = st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO referral_codes (user_id, code, created_at) VALUES (?, ?, ?)
				ON CONFLICT (user_id) DO UPDATE SET code = excluded.code, created_at = excluded.created_at`,
				userID, code, tx.Now())
			return err
		})
		if err == nil {
			return code, nil
		}
		if !strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return "", err
		}
	}
	return "", errors.New("referral: no free code")
}

// domainMailboxOf is an SQL condition on the users row alias u: the account
// lives on a user domain someone else owns, i.e. a domain owner made it
// (domains.isDomainMailbox). Such mailboxes draw their storage from the
// owner's pool and take no part in the program: no code, no referral, no
// bonus.
func domainMailboxOf(u string) string {
	return `EXISTS (SELECT 1 FROM domains dm WHERE dm.kind = 'user' AND dm.owner_user_id <> ` + u + `.id
		AND dm.name = substr(` + u + `.email, instr(` + u + `.email, '@') + 1))`
}

var domainMailbox = domainMailboxOf("u")

// DomainMailboxExpr is the SQL test "the account aliased u is a domain
// owner's mailbox", for other modules (the Business trial).
func DomainMailboxExpr(u string) string { return domainMailboxOf(u) }

// isDomainMailbox reports whether the account is a domain owner's mailbox.
func isDomainMailbox(ctx context.Context, st *store.Store, userID int64) (bool, error) {
	var is bool
	err := st.Reader().QueryRowContext(ctx, `SELECT `+domainMailbox+` FROM users u WHERE u.id = ?`, userID).Scan(&is)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return is, err
}

// referrerOf resolves a code to the account that may refer with it: active,
// not blocked, not a domain mailbox. 0 when there is none.
func referrerOf(ctx context.Context, st *store.Store, code string) (int64, error) {
	code = NormalizeCode(code)
	if code == "" {
		return 0, nil
	}
	var id int64
	err := st.Reader().QueryRowContext(ctx, `SELECT c.user_id FROM referral_codes c JOIN users u ON u.id = c.user_id
		WHERE c.code = ? AND u.status = ? AND NOT EXISTS (SELECT 1 FROM referral_blocked b WHERE b.user_id = c.user_id)
		AND NOT `+domainMailbox, code, store.UserActive).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

func blocked(ctx context.Context, st *store.Store, userID int64) (bool, error) {
	var n int
	err := st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM referral_blocked WHERE user_id = ?`, userID).Scan(&n)
	return n > 0, err
}

// ---------------------------------------------------------------- sign-up

// Signup is what accounts.signup knows about a new account made with an
// invite code.
type Signup struct {
	Code     string      // as sent by the sign-up page; "" = none
	User     *store.User // the new account
	Recovery string      // its recovery address (normalized), "" = none
	// SignedIn is the account the browser was signed in to when it signed
	// up (httpapi.UserFrom on the public route), nil = none.
	SignedIn *store.User
}

// Attach records the referral of a new account. It never fails the sign-up:
// an unknown code, a program that is off or a refused self-referral are
// silent; errors are logged.
func Attach(ctx context.Context, a *app.App, in Signup) {
	if in.Code == "" || in.User == nil {
		return
	}
	log := a.Log.With("module", "referral")
	if err := attach(ctx, a, in); err != nil {
		log.Warn("recording a referral failed", "user", in.User.ID, "err", err)
	}
}

func attach(ctx context.Context, a *app.App, in Signup) error {
	st := a.Store
	set := LoadSettings(ctx, st)
	if !set.Enabled {
		return nil
	}
	referrer, err := referrerOf(ctx, st, in.Code)
	if err != nil || referrer == 0 || referrer == in.User.ID {
		return err
	}
	if dm, err := isDomainMailbox(ctx, st, in.User.ID); err != nil || dm {
		return err
	}
	status, reason := StatusPending, ""
	switch {
	case in.SignedIn != nil && in.SignedIn.ID == referrer:
		status, reason = StatusRefused, ReasonSameBrowser
	case in.Recovery != "" && sameRecovery(ctx, st, referrer, in.Recovery):
		status, reason = StatusRefused, ReasonSameRecovery
	}
	return st.Write(ctx, func(tx *store.Tx) error {
		now := tx.Now()
		if status == StatusPending {
			// Sign-ups per referrer and 24 hours, counted from the rows
			// themselves in this transaction: survives a restart, and
			// sign-ups at the same moment cannot all pass.
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM referral_referrals
				WHERE referrer_id = ? AND created_at > ? AND status <> 'refused'`,
				referrer, now-(24*time.Hour).Milliseconds()).Scan(&n); err != nil {
				return err
			}
			if n >= set.PerReferrerDay {
				status, reason = StatusRefused, ReasonRate
			}
		}
		decided := int64(0)
		if status != StatusPending {
			decided = now
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO referral_referrals (referred_id, referrer_id, status, reason, created_at, decided_at)
			VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (referred_id) DO NOTHING`, in.User.ID, referrer, status, reason, now, decided)
		return err
	})
}

func sameRecovery(ctx context.Context, st *store.Store, userID int64, addr string) bool {
	var r string
	if err := st.Reader().QueryRowContext(ctx, `SELECT recovery_email FROM users WHERE id = ?`, userID).Scan(&r); err != nil {
		return false
	}
	a, b := CanonicalAddress(r), CanonicalAddress(addr)
	return a != "" && a == b
}

// CanonicalAddress is the form two spellings of one mailbox share, for
// comparing recovery addresses: lower case, without a +tag, and for Gmail
// without dots in the local part (googlemail.com is gmail.com). "" for
// something that is not an address.
func CanonicalAddress(addr string) string {
	addr = strings.ToLower(strings.TrimSpace(addr))
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return ""
	}
	local, domain := addr[:at], strings.TrimSuffix(addr[at+1:], ".")
	if i := strings.IndexByte(local, '+'); i > 0 {
		local = local[:i]
	}
	if domain == "googlemail.com" {
		domain = "gmail.com"
	}
	if domain == "gmail.com" {
		local = strings.ReplaceAll(local, ".", "")
	}
	return local + "@" + domain
}

// ---------------------------------------------------------------- qualification

// Result counts what one evaluation did.
type Result struct {
	Qualified, Refused, Revoked, Pruned int
}

type pendingRow struct {
	id, createdAt          int64
	referred, referrer     sql.NullInt64
	userCreated, lastLogin int64
	lastSeen               int64
	userStatus, refStatus  sql.NullString
	sent                   bool // outbound mail submitted on a later day
	refBlocked             bool
	domainMailbox          bool // either end is a domain owner's mailbox
}

// evaluate decides the pending referrals as of now, revokes qualified ones
// whose new account was suspended and prunes old rows.
func (s *service) evaluate(ctx context.Context, now time.Time) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var res Result
	set := LoadSettings(ctx, s.st)
	if set.Enabled {
		if err := s.qualify(ctx, set, now, &res); err != nil {
			return res, err
		}
	}
	// Revocation runs while the program is off too: a bonus earned by abuse
	// is taken back in any case.
	if err := s.revokeSuspended(ctx, &res); err != nil {
		return res, err
	}
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		r, err := tx.ExecContext(ctx, `DELETE FROM referral_referrals
			WHERE (referred_id IS NULL AND referrer_id IS NULL)
			   OR (status IN ('refused', 'revoked') AND decided_at < ?)`, now.Add(-keepDecided).UnixMilli())
		if err != nil {
			return err
		}
		n, _ := r.RowsAffected()
		res.Pruned = int(n)
		return nil
	})
	return res, err
}

func (s *service) qualify(ctx context.Context, set Settings, now time.Time, res *Result) error {
	// Mail sent: the delivery log's daily count of mail the account handed
	// to the outbound queue (internal/logs, logs_daily.sent; a count per UTC
	// day, nothing else), on a day that starts after the first 24 hours. A
	// message moved or appended into the Sent folder does not count. Without
	// the logs module (some test binaries) only sign-ins count.
	sent := "0"
	if s.hasTable(ctx, "logs_daily") {
		sent = `EXISTS (SELECT 1 FROM logs_daily ld WHERE ld.user_id = u.id AND ld.sent > 0
				AND ld.day > strftime('%Y-%m-%d', (u.created_at + 86400000) / 1000, 'unixepoch'))`
	}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT r.id, r.created_at, r.referred_id, r.referrer_id,
			COALESCE(u.created_at, 0), COALESCE(u.last_login_at, 0),
			COALESCE((SELECT max(last_seen_at) FROM sessions WHERE user_id = u.id), 0),
			u.status, ru.status, COALESCE(`+sent+`, 0),
			EXISTS (SELECT 1 FROM referral_blocked b WHERE b.user_id = r.referrer_id),
			COALESCE(`+domainMailbox+`, 0) OR COALESCE(`+domainMailboxOf("ru")+`, 0)
		FROM referral_referrals r
		LEFT JOIN users u ON u.id = r.referred_id
		LEFT JOIN users ru ON ru.id = r.referrer_id
		WHERE r.status = 'pending' ORDER BY r.id`)
	if err != nil {
		return err
	}
	var list []pendingRow
	for rows.Next() {
		var p pendingRow
		if err := rows.Scan(&p.id, &p.createdAt, &p.referred, &p.referrer, &p.userCreated, &p.lastLogin, &p.lastSeen,
			&p.userStatus, &p.refStatus, &p.sent, &p.refBlocked, &p.domainMailbox); err != nil {
			rows.Close()
			return err
		}
		list = append(list, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	nowMs := now.UnixMilli()
	for _, p := range list {
		reason := ""
		switch {
		case !p.referred.Valid:
			reason = ReasonDeleted
		case !p.referrer.Valid:
			reason = ReasonReferrerDeleted
		case p.refBlocked:
			reason = ReasonBlocked
		case p.domainMailbox:
			reason = ReasonDomainMailbox
		case nowMs > p.createdAt+(set.qualifyAge()+expireAfter).Milliseconds():
			reason = ReasonExpired
		}
		if reason != "" {
			if err := s.decide(ctx, p.id, StatusRefused, reason); err != nil {
				return err
			}
			res.Refused++
			continue
		}
		if !qualifies(p, set, nowMs) {
			continue
		}
		ok, err := s.grant(ctx, set, p.id, p.referred.Int64, p.referrer.Int64)
		if err != nil {
			return err
		}
		if ok {
			res.Qualified++
		}
	}
	return nil
}

// hasTable reports whether another module's table exists in this binary.
func (s *service) hasTable(ctx context.Context, name string) bool {
	var n int
	err := s.st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&n)
	return err == nil && n > 0
}

// qualifies: old enough, both accounts active, the new one used: a web
// sign-in or session activity at least a day after the sign-up, or mail
// submitted on a day after the first 24 hours.
func qualifies(p pendingRow, set Settings, nowMs int64) bool {
	if nowMs < p.userCreated+set.qualifyAge().Milliseconds() {
		return false
	}
	if p.userStatus.String != store.UserActive || p.refStatus.String != store.UserActive {
		return false
	}
	later := p.userCreated + usedAfter.Milliseconds()
	return p.lastLogin >= later || p.lastSeen >= later || p.sent
}

// decide closes a pending referral without a bonus.
func (s *service) decide(ctx context.Context, id int64, status, reason string) error {
	return s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE referral_referrals SET status = ?, reason = ?, decided_at = ?
			WHERE id = ? AND status = 'pending'`, status, reason, tx.Now(), id)
		return err
	})
}

// grant qualifies one referral: both bonuses (the referrer's up to the
// cap), in one transaction with the status change.
func (s *service) grant(ctx context.Context, set Settings, id, referred, referrer int64) (bool, error) {
	done := false
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		var status string
		if err := tx.QueryRowContext(ctx, `SELECT status FROM referral_referrals WHERE id = ?`, id).Scan(&status); err != nil || status != StatusPending {
			return err
		}
		var earned int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(sum(referrer_bonus), 0) FROM referral_referrals
			WHERE referrer_id = ? AND status = 'qualified'`, referrer).Scan(&earned); err != nil {
			return err
		}
		want := min(set.ReferrerBytes, max(set.ReferrerCap-earned, 0))
		rb, err := tx.AddQuotaBonus(ctx, referrer, want)
		if err != nil {
			return err
		}
		db, err := tx.AddQuotaBonus(ctx, referred, set.ReferredBytes)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE referral_referrals SET status = 'qualified', reason = '',
			referrer_bonus = ?, referred_bonus = ?, decided_at = ? WHERE id = ?`, rb, db, tx.Now(), id); err != nil {
			return err
		}
		// Two entries, neither naming the other account: a user's own
		// entries must not tell the referrer who signed up.
		if err := tx.Audit(ctx, store.AuditEntry{UserID: referred, Actor: "system", Action: "referral.bonus",
			Detail: map[string]any{"bytes": db, "as": "referred"}}); err != nil {
			return err
		}
		if err := tx.Audit(ctx, store.AuditEntry{UserID: referrer, Actor: "system", Action: "referral.bonus",
			Detail: map[string]any{"bytes": rb, "as": "referrer"}}); err != nil {
			return err
		}
		done = true
		return nil
	})
	return done, err
}

// revokeSuspended revokes qualified referrals whose new account is suspended.
func (s *service) revokeSuspended(ctx context.Context, res *Result) error {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT r.id FROM referral_referrals r JOIN users u ON u.id = r.referred_id
		WHERE r.status = 'qualified' AND u.status = ?`, store.UserSuspended)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		ok, err := revoke(ctx, s.st, id, ReasonSuspended, 0)
		if err != nil {
			return err
		}
		if ok {
			res.Revoked++
		}
	}
	return nil
}

// revoke takes both bonuses of a qualified referral back (a pending one is
// refused). actor is the administrator, 0 = the worker.
func revoke(ctx context.Context, st *store.Store, id int64, reason string, actor int64) (bool, error) {
	done := false
	err := st.Write(ctx, func(tx *store.Tx) error {
		var status string
		var referred, referrer sql.NullInt64
		var rb, db int64
		if err := tx.QueryRowContext(ctx, `SELECT status, referred_id, referrer_id, referrer_bonus, referred_bonus
			FROM referral_referrals WHERE id = ?`, id).Scan(&status, &referred, &referrer, &rb, &db); err != nil {
			return err
		}
		switch status {
		case StatusPending:
			_, err := tx.ExecContext(ctx, `UPDATE referral_referrals SET status = 'refused', reason = ?, decided_at = ? WHERE id = ?`,
				reason, tx.Now(), id)
			done = err == nil
			return err
		case StatusQualified:
		default:
			return nil
		}
		if referrer.Valid && rb > 0 {
			if _, err := tx.AddQuotaBonus(ctx, referrer.Int64, -rb); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
		if referred.Valid && db > 0 {
			if _, err := tx.AddQuotaBonus(ctx, referred.Int64, -db); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE referral_referrals SET status = 'revoked', reason = ?, decided_at = ? WHERE id = ?`,
			reason, tx.Now(), id); err != nil {
			return err
		}
		actorName := "system"
		if actor != 0 {
			actorName = "web"
		}
		detail := map[string]any{"reason": reason, "referrerBytes": rb, "referredBytes": db}
		if referred.Valid {
			detail["referred"] = referred.Int64
		}
		if err := tx.Audit(ctx, store.AuditEntry{UserID: actor, Actor: actorName, Action: "referral.revoke", Detail: detail}); err != nil {
			return err
		}
		done = true
		return nil
	})
	return done, err
}

// setBlocked takes a referrer out of the program (their pending referrals
// are refused, their referrer bonuses taken back; the accounts they invited
// keep theirs) or lets them back in (nothing is given back).
func setBlocked(ctx context.Context, st *store.Store, userID int64, on bool, actor int64) error {
	return st.Write(ctx, func(tx *store.Tx) error {
		if !on {
			if _, err := tx.ExecContext(ctx, `DELETE FROM referral_blocked WHERE user_id = ?`, userID); err != nil {
				return err
			}
			return tx.Audit(ctx, store.AuditEntry{UserID: actor, Actor: "web", Action: "referral.unblock",
				Detail: map[string]any{"user": userID}})
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO referral_blocked (user_id, blocked_at) VALUES (?, ?)
			ON CONFLICT (user_id) DO NOTHING`, userID, tx.Now()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM referral_codes WHERE user_id = ?`, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE referral_referrals SET status = 'refused', reason = ?, decided_at = ?
			WHERE referrer_id = ? AND status = 'pending'`, ReasonBlocked, tx.Now(), userID); err != nil {
			return err
		}
		var total int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(sum(referrer_bonus), 0) FROM referral_referrals
			WHERE referrer_id = ? AND status = 'qualified'`, userID).Scan(&total); err != nil {
			return err
		}
		if total > 0 {
			if _, err := tx.AddQuotaBonus(ctx, userID, -total); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE referral_referrals SET referrer_bonus = 0
				WHERE referrer_id = ? AND status = 'qualified'`, userID); err != nil {
				return err
			}
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: actor, Actor: "web", Action: "referral.block",
			Detail: map[string]any{"user": userID, "referrerBytes": total}})
	})
}

// ---------------------------------------------------------------- counts

// Counts are the referrals of one referrer.
type Counts struct {
	Pending     int64 `json:"pending"`
	Qualified   int64 `json:"qualified"`
	Refused     int64 `json:"refused"`
	Revoked     int64 `json:"revoked"`
	EarnedBytes int64 `json:"earnedBytes"` // referrer bonus in effect
}

func countsOf(ctx context.Context, st *store.Store, referrer int64) (Counts, error) {
	var c Counts
	err := st.Reader().QueryRowContext(ctx, `SELECT
			count(*) FILTER (WHERE status = 'pending'),
			count(*) FILTER (WHERE status = 'qualified'),
			count(*) FILTER (WHERE status = 'refused'),
			count(*) FILTER (WHERE status = 'revoked'),
			COALESCE(sum(referrer_bonus) FILTER (WHERE status = 'qualified'), 0)
		FROM referral_referrals WHERE referrer_id = ?`, referrer).Scan(&c.Pending, &c.Qualified, &c.Refused, &c.Revoked, &c.EarnedBytes)
	if err != nil {
		return c, fmt.Errorf("referral counts: %w", err)
	}
	return c, nil
}
