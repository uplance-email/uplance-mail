package notices

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"uplancemail/internal/events"
	"uplancemail/internal/store"
)

// Kinds of notices.
const (
	// KindHeld: an outgoing message is held by the automated scan; the
	// sender may allow a review of its content or withdraw it
	// (internal/outbound, docs/TEAM.md "Held mail").
	KindHeld = "held"
	// KindHeldRejected: a moderator rejected a held message, or nobody
	// released it in time (Facts.ExpiredDays; statement of reasons).
	KindHeldRejected = "held_rejected"
	// KindSendingSuspended: the account's sending was suspended
	// automatically after repeated blocks (statement of reasons).
	KindSendingSuspended = "sending_suspended"
	// KindAliasBlocked: a hide-my-email alias was blocked for sending
	// (statement of reasons).
	KindAliasBlocked = "alias_blocked"
	// KindAccountSuspended: a moderator suspended the account (statement of
	// reasons; also mailed to the recovery address).
	KindAccountSuspended = "account_suspended"
	// KindPlanEnding: a time-limited plan (the 14-day Business trial, a
	// month for a paid referral; store/grants.go) ends in a few days
	// (Facts.Deadline, Facts.Grant). Information, not a decision: no appeal.
	KindPlanEnding = "plan_ending"
	// KindDomainBlocklisted: one of the account's own verified domains
	// newly appeared on a public domain blocklist such as the Spamhaus DBL
	// (internal/diagnostics; Facts.Domain, Facts.Listings). Information
	// and help to get it removed, not a decision of ours: no appeal.
	KindDomainBlocklisted = "domain_blocklisted"
)

// EventAdded is published to the account when a notice is added (the web
// app refreshes its banner). Data: {id, kind}.
const EventAdded events.Type = "notices.added"

// Reasons of the automated scan as the notices name them: what the scan
// found, never what the message said.
const (
	ReasonBlocklist     = "blocklist"     // a link to a domain on a spam block list
	ReasonPhishing      = "phishing"      // phishing wording or deceptive links
	ReasonImpersonation = "impersonation" // the sender name imitates a well-known company
	ReasonBulk          = "bulk"          // looks like mass mail
	ReasonNewAccount    = "new_account"   // a new account sending links (no mass mail)
	ReasonAttachment    = "attachment"    // a dangerous kind of attachment
	ReasonMalware       = "malware"       // an attachment contains malware
	ReasonScanError     = "scan_error"    // the virus scan could not run
)

// Alias block causes (Facts.Cause).
const (
	CauseSpam    = "spam"
	CauseBounces = "bounces"
)

// Facts are what a notice states. Each kind uses some of them (texts.go).
// None of them may be message content: no subject, no text, no file name.
type Facts struct {
	At          time.Time // when the message was sent, or when the decision was made
	Rcpts       int       // number of recipients
	Domains     []string  // recipient domains
	Reasons     []string  // Reason* of the automated scan
	Blocks      int       // blocks counted for a suspension
	WindowHours int       // the window they were counted in
	Alias       string    // the alias (KindAliasBlocked)
	Cause       string    // Cause* (KindAliasBlocked)
	Deadline    time.Time // until when the sender may answer (KindHeld)
	Email       string    // the account's address (KindAccountSuspended)
	Note        string    // a moderator's own words, shown as typed
	Consented   bool      // the moderator saw the content with the sender's consent
	// ExpiredDays: the held message was not released within this many days
	// and was rejected automatically (KindHeldRejected; 0 = a moderator
	// rejected it).
	ExpiredDays int
	// AutomatedDetection: automated means helped to detect it
	// (KindAccountSuspended; the scan-based kinds always say so).
	AutomatedDetection bool
	// Grant is the source of the plan that ends (KindPlanEnding): "trial"
	// or "referral".
	Grant string
	// Domain and Listings: the account's domain and the blocklists it was
	// found on (KindDomainBlocklisted).
	Domain   string
	Listings []Listing
}

// Listing is one blocklist a domain was found on.
type Listing struct {
	Zone      string // e.g. dbl.spamhaus.org
	Meaning   string // what the list's answer means, e.g. "Spamhaus DBL spam domain"
	DelistURL string // where to look it up and ask for removal
}

// Notice is one notice to add.
type Notice struct {
	UserID int64
	Kind   string
	Ref    string // what it is about, e.g. "queue:123"
	Facts  Facts
	// MailTo is where the mailbox copy goes instead of the account's own
	// address: one of the account's hide-my-email aliases, so the queue
	// never shows the alias next to the account.
	MailTo string
	// MailRecovery sends a copy to the account's confirmed recovery
	// address too (a suspended account cannot sign in).
	MailRecovery bool
}

// maxNote caps a moderator's note.
const maxNote = 1000

// Add stores n inside tx in the account's language and publishes
// EventAdded when tx commits. The module's worker copies it into the
// mailbox shortly after. It returns the notice's id.
func Add(ctx context.Context, tx *store.Tx, n Notice) (int64, error) {
	if n.UserID <= 0 {
		return 0, fmt.Errorf("%w: notice without an account", store.ErrInvalid)
	}
	if _, ok := texts[n.Kind]; !ok {
		return 0, fmt.Errorf("%w: notice kind %q", store.ErrInvalid, n.Kind)
	}
	lang, err := userLang(ctx, tx, n.UserID)
	if err != nil {
		return 0, err
	}
	if n.Facts.At.IsZero() {
		n.Facts.At = time.Now()
	}
	n.Facts.Note = clip(strings.TrimSpace(n.Facts.Note), maxNote)
	now := time.Now().UnixMilli()
	res, err := tx.ExecContext(ctx, `INSERT INTO notices_items (user_id, kind, ref, lang, title, body, created_at, mail_to, mail_recovery)
		VALUES (?, ?, ?, ?, '', '', ?, ?, ?)`, n.UserID, n.Kind, clip(n.Ref, 100), lang, now, strings.ToLower(strings.TrimSpace(n.MailTo)), n.MailRecovery)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	// The text names the notice's own number (the reference for an
	// appeal), so it is rendered once the row has one.
	title, body := render(lang, n.Kind, refOf(id), n.Facts)
	if _, err := tx.ExecContext(ctx, `UPDATE notices_items SET title = ?, body = ? WHERE id = ?`, title, body, id); err != nil {
		return 0, err
	}
	tx.Emit(events.Event{Type: EventAdded, UserID: n.UserID, Data: map[string]any{"id": id, "kind": n.Kind}})
	return id, nil
}

// Recent reports whether the account already got a notice of this kind
// about ref since the given time (to keep repeated findings, such as a
// domain that drops off a blocklist and comes back, from flooding it).
func Recent(ctx context.Context, tx *store.Tx, userID int64, kind, ref string, since time.Time) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM notices_items WHERE user_id = ? AND kind = ? AND ref = ? AND created_at >= ?`,
		userID, kind, clip(ref, 100), since.UnixMilli()).Scan(&n)
	return n > 0, err
}

// refOf is the reference people quote in an appeal.
func refOf(id int64) string { return fmt.Sprintf("M-%d", id) }

type rowQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// userLang is the account's language for system mail: web.language "en",
// else German (also when it is automatic, as other system mail).
func userLang(ctx context.Context, db rowQueryer, userID int64) (string, error) {
	var v string
	err := db.QueryRowContext(ctx, `SELECT value FROM user_settings WHERE user_id = ? AND key = 'web.language'`, userID).Scan(&v)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "de", nil
	case err != nil:
		return "", err
	case v == "en":
		return "en", nil
	}
	return "de", nil
}

// clip cuts s to at most n bytes without splitting a character.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}
