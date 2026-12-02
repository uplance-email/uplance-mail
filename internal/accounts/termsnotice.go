package accounts

// The one-time notice about a new version of the terms of use and the
// privacy policy. It informs, it does not ask for consent (the changes it
// announces are not material): dismissing it records that the account saw
// the version, in accounts_terms_seen, apart from the acceptances of
// sign-up (user_terms). An account whose sign-up accepted the current
// version, or that dismissed the notice for it, does not see it.
//
//	GET  /api/account/terms-notice   {current, show}
//	POST /api/account/terms-notice   {version}: dismissed (must be the current version)

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/legal/terms"
	"uplancemail/internal/store"
)

// limitTermsNotice bounds the dismissals per account (one is all it takes).
var limitTermsNotice = auth.Limit{Max: 20, Window: time.Hour}

func (h *handler) termsNoticeRoutes() {
	h.api.User("GET /api/account/terms-notice", h.getTermsNotice)
	h.api.User("POST /api/account/terms-notice", h.ackTermsNotice)
}

// termsNoticeDue reports whether userID should see the notice for the
// current version.
func (h *handler) termsNoticeDue(ctx context.Context, userID int64) (bool, error) {
	var n int
	err := h.st.Reader().QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM user_terms WHERE user_id = ?1 AND version = ?2)
		+ (SELECT count(*) FROM accounts_terms_seen WHERE user_id = ?1 AND version = ?2)`, userID, terms.Version).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	return n == 0, err
}

func (h *handler) getTermsNotice(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	due, err := h.termsNoticeDue(r.Context(), u.ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"current": terms.Version, "show": due})
	return nil
}

func (h *handler) ackTermsNotice(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var in struct {
		Version string `json:"version"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := h.limit(ctx, "accounts:terms_notice:"+strconv.FormatInt(u.ID, 10), limitTermsNotice, true); err != nil {
		return err
	}
	if in.Version != terms.Version {
		// A tab from before a newer version: it did not show that one.
		return httpapi.Conflict("terms_changed", "The terms changed again. Reload the page.")
	}
	err := h.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO accounts_terms_seen (user_id, version, seen_at) VALUES (?, ?, ?)
			ON CONFLICT (user_id) DO UPDATE SET version = excluded.version, seen_at = excluded.seen_at`,
			u.ID, terms.Version, tx.Now())
		return err
	})
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"current": terms.Version, "show": false})
	return nil
}
