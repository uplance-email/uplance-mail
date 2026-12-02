package booking

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/referral"
	"uplancemail/internal/store"
)

// settingMACKey is the instance setting with the random key of the
// recipient HMAC (made on first use; hex). Changing it makes the stored
// opt-outs and counts meaningless.
const settingMACKey = "booking.mac_key"

// macKey is the HMAC key of recipient addresses, made on first use.
func (s *service) macKey(ctx context.Context) ([]byte, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if s.key != nil {
		return s.key, nil
	}
	v, ok, err := s.st.GetSetting(ctx, settingMACKey)
	if err != nil {
		return nil, err
	}
	if k, err := hex.DecodeString(strings.TrimSpace(v)); ok && err == nil && len(k) >= 32 {
		s.key = k
		return k, nil
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if err := s.st.SetSetting(ctx, settingMACKey, hex.EncodeToString(k)); err != nil {
		return nil, err
	}
	s.key = k
	return k, nil
}

// rcptMAC is the stored form of a recipient: HMAC-SHA256 of the address in
// the form two spellings of one mailbox share (lower case, without +tag,
// Gmail without dots; referral.CanonicalAddress).
func (s *service) rcptMAC(ctx context.Context, addr string) ([]byte, error) {
	c := referral.CanonicalAddress(addr)
	if c == "" {
		return nil, store.ErrInvalid
	}
	k, err := s.macKey(ctx)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, k)
	m.Write([]byte("booking rcpt v1\x00" + c))
	return m.Sum(nil), nil
}

func optoutToken(mac []byte) string { return base64.RawURLEncoding.EncodeToString(mac) }

func (s *service) optedOut(ctx context.Context, mac []byte) (bool, error) {
	var one int
	err := s.st.Reader().QueryRowContext(ctx, `SELECT 1 FROM booking_optout WHERE mac = ?`, mac).Scan(&one)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return false, err
}

// rcptRequests is how many booking requests went to the address in the
// last 24 hours.
func rcptRequests(ctx context.Context, q queryer, mac []byte, now time.Time) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM booking_rcpt_events WHERE mac = ? AND at > ?`, mac, now.Add(-24*time.Hour).UnixMilli()).Scan(&n)
	return n, err
}

// optout is POST /api/public/booking/optout {token}: the token is the
// address's HMAC from a booking mail's link (only who got the mail has it);
// that address gets no further booking mail. Unknown tokens are accepted
// the same way (nothing to tell).
func (s *service) optout(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.takeClient(r, "cancel", cancelLimit); err != nil {
		return err
	}
	var in tokenInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	mac, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(in.Token))
	if err != nil || len(mac) != sha256.Size {
		return store.ErrNotFound
	}
	ctx := r.Context()
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO booking_optout (mac, created_at) VALUES (?, ?)`, mac, tx.Now())
		return err
	})
	if err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// optin is POST /api/public/booking/optin {token}: the same token (from a
// booking mail's opt-out link) allows booking mail to that address again.
func (s *service) optin(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.takeClient(r, "cancel", cancelLimit); err != nil {
		return err
	}
	var in tokenInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	mac, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(in.Token))
	if err != nil || len(mac) != sha256.Size {
		return store.ErrNotFound
	}
	ctx := r.Context()
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM booking_optout WHERE mac = ?`, mac)
		return err
	})
	if err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}
