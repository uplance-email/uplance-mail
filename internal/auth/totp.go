package auth

// Authenticator apps: TOTP as in RFC 6238 with the parameters every app
// supports (HMAC-SHA1, 6 digits, 30 seconds). A code is accepted for the
// current time step and one step on either side (clock drift), and never
// twice: auth_totp.last_step remembers the highest step that was accepted.

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"image/png"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"uplancemail/internal/store"
)

const (
	totpPeriod = 30 // seconds
	totpDigits = 6
	totpSkew   = 1 // steps accepted before and after the current one
)

var totpOpts = totp.ValidateOpts{Period: totpPeriod, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}

// totpStep returns the time step whose code equals code (six digits), looking
// at the current step and totpSkew steps around it. Every candidate is
// compared in constant time and none is skipped.
func totpStep(secret, code string, now time.Time) (step int64, ok bool) {
	cur := now.Unix() / totpPeriod
	found := 0
	for d := int64(-totpSkew); d <= totpSkew; d++ {
		want, err := totp.GenerateCodeCustom(secret, time.Unix((cur+d)*totpPeriod, 0), totpOpts)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			step, found = cur+d, 1
		}
	}
	return step, found == 1
}

// TOTPSetup is what the user needs to add the account to an authenticator app.
type TOTPSetup struct {
	Secret string // base32, for typing it in by hand
	URL    string // otpauth://totp/...
	QR     string // the URL as a QR code: PNG as a data: URL
}

// BeginTOTP starts enrolling an authenticator app: it stores a new secret
// that is not active until ConfirmTOTP proves the app produces its codes.
// issuer is the product name shown in the app.
func (s *Service) BeginTOTP(ctx context.Context, u *store.User, sess *store.Session, reauth, issuer string) (*TOTPSetup, error) {
	key, err := totp.Generate(totp.GenerateOpts{Issuer: issuer, AccountName: u.Email, Period: totpPeriod, SecretSize: 20,
		Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		return nil, err
	}
	img, err := key.Image(264, 264)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if err := s.useReauth(ctx, tx, u, sess, reauth); err != nil {
			return err
		}
		var confirmed int64
		err := tx.QueryRowContext(ctx, `SELECT confirmed_at FROM auth_totp WHERE user_id = ?`, u.ID).Scan(&confirmed)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if confirmed > 0 {
			return ErrTOTPExists
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO auth_totp (user_id, secret, created_at) VALUES (?, ?, ?)
			ON CONFLICT (user_id) DO UPDATE SET secret = excluded.secret, created_at = excluded.created_at, last_step = 0`,
			u.ID, key.Secret(), s.now().UnixMilli())
		return err
	})
	if err != nil {
		return nil, err
	}
	return &TOTPSetup{Secret: key.Secret(), URL: key.URL(), QR: "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())}, nil
}

// ConfirmTOTP activates the authenticator app started with BeginTOTP once
// the user enters a current code from it. If this turns 2FA on, recovery
// codes are generated and returned (shown once), the auth epoch is bumped and
// the user's other web sessions end.
func (s *Service) ConfirmTOTP(ctx context.Context, u *store.User, sess *store.Session, code string) (recoveryCodes []string, err error) {
	ids, err := s.reserve(ctx, s.accountChecks(u.ID)...)
	if err != nil {
		return nil, err
	}
	var secret string
	var created int64
	err = s.st.Reader().QueryRowContext(ctx, `SELECT secret, created_at FROM auth_totp WHERE user_id = ? AND confirmed_at = 0`, u.ID).Scan(&secret, &created)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && s.now().Sub(time.UnixMilli(created)) > totpPendingTTL) {
		s.release(ids)
		return nil, ErrNoPendingTOTP
	} else if err != nil {
		s.release(ids)
		return nil, err
	}
	norm := normalizeCode(code)
	step, ok := int64(0), false
	if isTOTPCode(norm) {
		step, ok = totpStep(secret, norm, s.now())
	}
	if !ok {
		return nil, ErrMFAFailed // the reserved attempt stays counted
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		wasOn, err := mfaEnabled(ctx, tx, u.ID)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE auth_totp SET confirmed_at = ?, last_step = ? WHERE user_id = ? AND confirmed_at = 0 AND secret = ?`,
			s.now().UnixMilli(), step, u.ID, secret)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNoPendingTOTP
		}
		if !wasOn {
			if recoveryCodes, err = replaceRecoveryCodes(ctx, tx, u.ID); err != nil {
				return err
			}
		}
		return s.recordChange(ctx, tx, mfaChange{userID: u.ID, actorID: u.ID, action: "auth.2fa.totp_enabled", change: "totp_enabled",
			revoke: !wasOn, keepSession: sess.ID})
	})
	s.release(ids)
	if err != nil {
		return nil, err
	}
	return recoveryCodes, nil
}

// RemoveTOTP removes the authenticator app. If no passkey is left either,
// this turns 2FA off.
func (s *Service) RemoveTOTP(ctx context.Context, u *store.User, sess *store.Session, reauth string) error {
	return s.st.Write(ctx, func(tx *store.Tx) error {
		if err := s.useReauth(ctx, tx, u, sess, reauth); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM auth_totp WHERE user_id = ? AND confirmed_at > 0`, u.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return store.ErrNotFound
		}
		return s.recordChange(ctx, tx, mfaChange{userID: u.ID, actorID: u.ID, action: "auth.2fa.totp_removed", change: "totp_removed",
			revoke: true, keepSession: sess.ID})
	})
}
