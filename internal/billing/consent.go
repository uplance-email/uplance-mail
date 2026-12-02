package billing

// The consent to start the service during the withdrawal period (§ 356
// Abs. 4, § 357a Abs. 2 BGB): a consumer who withdraws from a service owes
// a pro-rata amount only if they asked expressly for the service to start
// before the withdrawal period ended, after being told so. A waiver of the
// withdrawal right itself is not possible for services. The payment page
// shows the text with a checkbox (not ticked); ticking it records the
// consent here, before the purchase button is enabled. We keep the text's
// version and the time, bound to the checkout; nothing about the person.

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// ConsentVersion names the consent text below; change it with the text.
const ConsentVersion = "start-w1"

// The consent text (shown on the payment page and quoted in the contract
// confirmation).
const (
	ConsentDE = "Ich verlange ausdrücklich, dass Uplance Mail vor Ablauf der Widerrufsfrist mit der Leistung beginnt. " +
		"Mir ist bekannt, dass ich bei einem Widerruf einen Betrag für die bis dahin erbrachte Leistung zahle " +
		"und dass mein Widerrufsrecht bei vollständiger Vertragserfüllung erlischt."
	ConsentEN = "I expressly request that Uplance Mail starts the service before the withdrawal period ends. " +
		"I know that if I withdraw I pay an amount for the service provided until then, " +
		"and that my right of withdrawal ends when the contract has been fully performed."
)

var payConsentLimit = auth.Limit{Max: 30, Window: 10 * time.Minute}

// payConsent is POST /api/pay/consent {checkout, version} on the payment
// origin: the checkbox was ticked for this checkout.
func (s *service) payConsent(w http.ResponseWriter, r *http.Request) error {
	if !s.enabled() {
		return ErrNotConfigured
	}
	if httpapi.IsOnion(r) {
		return ErrOnion
	}
	if !s.sameOrigin(r) {
		return errCrossOrigin
	}
	if _, ok := s.a.Auth.Take("billing:consent:"+auth.ClientKey(s.a.API.ClientIP(r)), payConsentLimit); !ok {
		return &auth.RateLimitedError{RetryAfter: payConsentLimit.Window}
	}
	ctx := r.Context()
	var in struct {
		Checkout string `json:"checkout"`
		Version  string `json:"version"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if in.Version != ConsentVersion {
		return httpapi.Invalid(map[string]string{"version": "The consent text has changed: reload the page."})
	}
	if !refRe.MatchString(in.Checkout) {
		return errTokenInvalid
	}
	var at int64
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		var uid, created, completed, prev int64
		var purpose string
		err := tx.QueryRowContext(ctx, `SELECT user_id, purpose, created_at, completed_at, consent_at FROM billing_checkouts WHERE token = ?`,
			in.Checkout).Scan(&uid, &purpose, &created, &completed, &prev)
		if errors.Is(err, sql.ErrNoRows) {
			return errTokenInvalid
		} else if err != nil {
			return err
		}
		now := s.now()
		if purpose != PurposeCheckout || completed != 0 || now.Sub(time.UnixMilli(created)) > 24*time.Hour {
			return errTokenInvalid
		}
		if prev != 0 {
			at = prev // ticked again: the first time counts
			return nil
		}
		at = now.UnixMilli()
		if _, err := tx.ExecContext(ctx, `UPDATE billing_checkouts SET consent_version = ?, consent_at = ? WHERE token = ?`,
			ConsentVersion, at, in.Checkout); err != nil {
			return err
		}
		u, err := tx.UserByID(ctx, uid)
		if err != nil {
			return err
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: uid, Actor: "web", Action: "billing.consent", Target: u.Email,
			Detail: map[string]any{"version": ConsentVersion}})
	})
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"at": time.UnixMilli(at).UTC()})
	return nil
}

// consentOf is the consent recorded for the checkout that started a
// subscription (zero time: none).
func (s *service) consentOf(ctx context.Context, q queryRower, subscriptionID string) (version string, at time.Time) {
	var ms int64
	if err := q.QueryRowContext(ctx, `SELECT consent_version, consent_at FROM billing_checkouts WHERE subscription_id = ? AND consent_at > 0
		ORDER BY created_at DESC LIMIT 1`, subscriptionID).Scan(&version, &ms); err != nil || ms == 0 {
		return "", time.Time{}
	}
	return version, time.UnixMilli(ms)
}

// flagNoConsent: a purchase completed without a recorded consent (the page
// skipped it, an old page, the Dashboard). The contract stands; but in a
// withdrawal nothing may be charged for the time used, and the admins
// should know.
func (s *service) flagNoConsent(ctx context.Context, uid int64, sessionID string) {
	target := ""
	if u, err := s.st.UserByID(ctx, uid); err == nil {
		target = u.Email
	}
	if err := s.st.Audit(ctx, store.AuditEntry{Actor: "stripe", Action: "billing.no_consent", Target: target,
		Detail: map[string]any{"session": sessionID}}); err != nil {
		s.log.Warn("billing: audit", "err", err)
	}
	s.attention(ctx, uid, "A purchase was completed without the recorded consent to start the service during the withdrawal period "+
		"(session "+sessionID+"). If the customer withdraws, refund the full amount (no value for the time used).")
}
