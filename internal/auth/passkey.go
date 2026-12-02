package auth

// Passkeys and security keys (WebAuthn).
//
// Relying party. A WebAuthn credential is bound to a relying party ID, which
// must be the host the browser is on (or a parent domain of it). This server
// is reachable under several unrelated hosts (uplance.email,
// mail.uplance.cloud, mail.casacloner.com), so there is no common ID: each
// configured host is its own relying party. For every ceremony the RP ID is the Host of the request,
// provided it is one of the configured hosts (WebAuthnConfig.Hosts); the only
// origin accepted is https://<that host>. The Host header is not trusted
// beyond that lookup: the browser signs the real origin into the response and
// the authenticator signs the RP ID hash, and both are verified.
//
// Consequences, by design:
//   - A passkey is stored with the RP ID it was created for (auth_passkeys.rp_id)
//     and is offered and accepted on that host only. A passkey registered on
//     mail.uplance.cloud does not exist for a browser on mail.casacloner.com;
//     users who use both hosts register one on each.
//   - 2FA itself is per account, not per host: a passkey on one host turns it
//     on everywhere. On a host without a matching passkey the second step
//     offers the authenticator app and recovery codes (MFAChallenge.PasskeyHosts
//     names where the passkeys work).
//   - Removing a host from the configuration makes its passkeys unusable, not
//     forgotten; they work again when the host returns.
//
// Moved web app (WebAuthnConfig.Related). After the web app moved from
// mail.uplance.cloud to uplance.email the passkeys made on the old host keep
// their RP ID. On the new host a ceremony may name the old RP ID instead of
// its own, with the new origin: WebAuthn Related Origin Requests. The
// browser then fetches https://<old host>/.well-known/webauthn and goes on
// only if that lists the new origin (RelatedOrigins; Chrome/Edge 128+,
// Safari 18+). The server accepts exactly that pair: RP ID of the old host,
// origin of the new one, never an origin it was not configured with. New
// passkeys are always made for the host the browser is on. Where a browser
// cannot do this, the password and the other second factors work as
// before, and the old host still serves the app for one sign-in when asked
// to (/login?legacy=1, internal/httpapi/redirect.go).
//
// Roles. As a second factor (after the password) user verification is
// "preferred": password + possession. A passkey alone (usernameless sign-in
// with a discoverable credential) requires user verification: possession +
// PIN/biometry. Registration asks for a discoverable credential ("preferred")
// and no attestation.

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"

	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"uplancemail/internal/store"
)

var (
	// ErrPasskeysUnavailable: the request's host is not a configured relying party.
	ErrPasskeysUnavailable = errors.New("auth: passkeys are not available on this address")
	// ErrNoPasskey: the user has no passkey for this host.
	ErrNoPasskey = errors.New("auth: no passkey for this address")
	// ErrPasskeyFailed: a registration or usernameless sign-in did not verify.
	// Deliberately vague: unknown credential, wrong host, bad signature and
	// suspended account all look the same.
	ErrPasskeyFailed = errors.New("auth: passkey not accepted")
	// ErrTooManyPasskeys: the per-user cap is reached.
	ErrTooManyPasskeys = fmt.Errorf("auth: at most %d passkeys", maxPasskeys)
)

// WebAuthnConfig tells the service which web hosts it is served under.
type WebAuthnConfig struct {
	// Hosts are the names users open the web app with, e.g.
	// "uplance.email"; each one is its own relying party ID.
	Hosts []string
	// DisplayName is shown by authenticators next to the account.
	DisplayName string
	// Insecure additionally accepts the http:// origin of the request's host
	// and port. Development and tests only (browsers allow WebAuthn without
	// TLS on localhost).
	Insecure bool
	// Related lists, per host, the other relying party IDs whose passkeys
	// are accepted there with that host's origin (Related Origin Requests),
	// e.g. "uplance.email": {"mail.uplance.cloud"}. Both must be in Hosts.
	Related map[string][]string
}

type waConfig struct {
	hosts    map[string]bool
	name     string
	insecure bool
	related  map[string][]string // host -> other RP IDs usable there
}

// ConfigureWebAuthn enables passkeys for the given hosts. Until it is called
// every passkey operation fails with ErrPasskeysUnavailable.
func (s *Service) ConfigureWebAuthn(c WebAuthnConfig) {
	cfg := &waConfig{hosts: map[string]bool{}, name: strings.TrimSpace(c.DisplayName), insecure: c.Insecure}
	if cfg.name == "" {
		cfg.name = "Uplance Mail"
	}
	for _, h := range c.Hosts {
		if h = normalizeHost(h); h != "" && protocol.ValidateRPID(h) == nil {
			cfg.hosts[h] = true
		}
	}
	for host, ids := range c.Related {
		host = normalizeHost(host)
		if !cfg.hosts[host] {
			continue
		}
		for _, id := range ids {
			if id = normalizeHost(id); cfg.hosts[id] && id != host && !slices.Contains(cfg.related[host], id) {
				if cfg.related == nil {
					cfg.related = map[string][]string{}
				}
				cfg.related[host] = append(cfg.related[host], id)
			}
		}
	}
	s.wa.Store(cfg)
}

// RelatedRPIDs returns the relying party IDs of other hosts whose passkeys
// work on host (WebAuthnConfig.Related), nil if none.
func (s *Service) RelatedRPIDs(host string) []string {
	cfg := s.wa.Load()
	if cfg == nil {
		return nil
	}
	return slices.Clone(cfg.related[normalizeHost(host)])
}

// RelatedOrigins returns the origins that may use passkeys of relying party
// rpID (the body of https://<rpID>/.well-known/webauthn), sorted; nil if none.
func (s *Service) RelatedOrigins(rpID string) []string {
	cfg := s.wa.Load()
	if cfg == nil {
		return nil
	}
	rpID = normalizeHost(rpID)
	var out []string
	for host, ids := range cfg.related {
		if slices.Contains(ids, rpID) {
			out = append(out, "https://"+host)
		}
	}
	sort.Strings(out)
	return out
}

// rpIDsFor lists the relying party IDs usable on a request host: its own
// first, then the related ones. nil if the host is not one of ours.
func (s *Service) rpIDsFor(host string) []string {
	own := s.rpIDFor(host)
	if own == "" {
		return nil
	}
	return append([]string{own}, s.wa.Load().related[own]...)
}

// PasskeyUsableOn reports whether a passkey of relying party rpID can be
// used on a request host (its own, or a related one).
func (s *Service) PasskeyUsableOn(host, rpID string) bool {
	return rpID != "" && slices.Contains(s.rpIDsFor(host), rpID)
}

// WebAuthnHosts returns the configured relying party hosts, sorted.
func (s *Service) WebAuthnHosts() []string {
	cfg := s.wa.Load()
	if cfg == nil {
		return nil
	}
	out := make([]string, 0, len(cfg.hosts))
	for h := range cfg.hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// normalizeHost reduces a Host header to the bare lowercase name.
func normalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return strings.TrimSuffix(strings.Trim(h, "[]"), ".")
}

// rpIDFor returns the relying party ID for a request host, "" if the host is
// not one of ours.
func (s *Service) rpIDFor(host string) string {
	cfg := s.wa.Load()
	if cfg == nil {
		return ""
	}
	if h := normalizeHost(host); cfg.hosts[h] {
		return h
	}
	return ""
}

// PasskeysAvailable reports whether passkeys can be used on a request host.
func (s *Service) PasskeysAvailable(host string) bool { return s.rpIDFor(host) != "" }

// relyingParty builds the WebAuthn relying party of a request host itself.
func (s *Service) relyingParty(host string) (*webauthn.WebAuthn, string, error) {
	return s.relyingPartyAs(host, "")
}

// relyingPartyAs builds the relying party rpID ("" = the host's own) for a
// request host. A related RP ID (WebAuthnConfig.Related) is verified with
// the request host's origin; any other RP ID is ErrPasskeysUnavailable.
func (s *Service) relyingPartyAs(host, rpID string) (*webauthn.WebAuthn, string, error) {
	own := s.rpIDFor(host)
	if own == "" {
		return nil, "", ErrPasskeysUnavailable
	}
	if rpID == "" {
		rpID = own
	} else if rpID = normalizeHost(rpID); !slices.Contains(s.rpIDsFor(host), rpID) {
		return nil, "", ErrPasskeysUnavailable
	}
	cfg := s.wa.Load()
	// Exactly the request host's own origin (and its http:// form in
	// development). Never a subdomain or a wildcard, also not for a related
	// RP ID: a page on any other host, e.g. a customer's mta-sts.<domain>
	// or pay.<domain>, must not be able to use these passkeys
	// (TestRelatedOriginPasskeys checks a subdomain origin is refused).
	origins := []string{"https://" + own}
	if cfg.insecure {
		origins = append(origins, "http://"+strings.ToLower(strings.TrimSpace(host)))
	}
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL, TimeoutUVD: ceremonyTTL}
	rp, err := webauthn.New(&webauthn.Config{
		RPID:                  rpID,
		RPDisplayName:         cfg.name,
		RPOrigins:             origins,
		AttestationPreference: protocol.PreferNoAttestation,
		Timeouts:              webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
		// Some browsers and password managers volunteer extension outputs
		// (credProps); they carry nothing we act on.
		ExtensionsUnsolicitedOutputPolicy: protocol.UnsolicitedOutputPolicyIgnore,
	})
	if err != nil {
		return nil, "", err
	}
	return rp, rpID, nil
}

// ---------------------------------------------------------------- storage

// Passkey is one registered WebAuthn credential.
type Passkey struct {
	ID         int64
	UserID     int64
	RPID       string // the host it works on
	Name       string
	CreatedAt  time.Time
	LastUsedAt time.Time

	cred webauthn.Credential
}

// listPasskeys returns a user's passkeys, for one relying party or ("") all.
func listPasskeys(ctx context.Context, q querier, userID int64, rpID string) ([]*Passkey, error) {
	query := `SELECT id, user_id, rp_id, name, data, created_at, last_used_at FROM auth_passkeys WHERE user_id = ?`
	args := []any{userID}
	if rpID != "" {
		query += ` AND rp_id = ?`
		args = append(args, rpID)
	}
	rows, err := q.QueryContext(ctx, query+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Passkey
	for rows.Next() {
		var pk Passkey
		var data string
		var created, used int64
		if err := rows.Scan(&pk.ID, &pk.UserID, &pk.RPID, &pk.Name, &data, &created, &used); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(data), &pk.cred); err != nil {
			return nil, fmt.Errorf("auth: passkey %d: %w", pk.ID, err)
		}
		pk.CreatedAt = time.UnixMilli(created)
		if used > 0 {
			pk.LastUsedAt = time.UnixMilli(used)
		}
		out = append(out, &pk)
	}
	return out, rows.Err()
}

// savePasskeyUse stores the credential record after a successful assertion
// (signature counter, backup state) and stamps the use.
func (s *Service) savePasskeyUse(ctx context.Context, tx *store.Tx, pk *Passkey) error {
	data, err := json.Marshal(pk.cred)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE auth_passkeys SET data = ?, last_used_at = ? WHERE id = ? AND user_id = ?`,
		string(data), s.now().UnixMilli(), pk.ID, pk.UserID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errFactorUsed // removed in the meantime
	}
	return nil
}

// waUser adapts an account to the library's User interface.
type waUser struct {
	handle  []byte
	name    string
	display string
	creds   []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return u.handle }
func (u *waUser) WebAuthnName() string                       { return u.name }
func (u *waUser) WebAuthnDisplayName() string                { return u.display }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// passkeyUser loads the WebAuthn view of an account for one relying party.
// With create a user handle is made if the account has none yet; otherwise a
// missing handle yields a user without credentials.
func (s *Service) passkeyUser(ctx context.Context, u *store.User, rpID string, create bool) (*waUser, []*Passkey, error) {
	wu := &waUser{name: u.Email, display: u.DisplayName}
	if wu.display == "" {
		wu.display = u.Email
	}
	err := s.st.Reader().QueryRowContext(ctx, `SELECT handle FROM auth_passkey_users WHERE user_id = ?`, u.ID).Scan(&wu.handle)
	switch {
	case errors.Is(err, sql.ErrNoRows) && create:
		handle := make([]byte, 32)
		if _, err := rand.Read(handle); err != nil {
			return nil, nil, err
		}
		err = s.st.Write(ctx, func(tx *store.Tx) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO auth_passkey_users (user_id, handle) VALUES (?, ?) ON CONFLICT (user_id) DO NOTHING`,
				u.ID, handle); err != nil {
				return err
			}
			return tx.QueryRowContext(ctx, `SELECT handle FROM auth_passkey_users WHERE user_id = ?`, u.ID).Scan(&wu.handle)
		})
		if err != nil {
			return nil, nil, err
		}
	case errors.Is(err, sql.ErrNoRows):
		return wu, nil, nil
	case err != nil:
		return nil, nil, err
	}
	pks, err := listPasskeys(ctx, s.st.Reader(), u.ID, rpID)
	if err != nil {
		return nil, nil, err
	}
	for _, pk := range pks {
		wu.creds = append(wu.creds, pk.cred)
	}
	return wu, pks, nil
}

// ceremony is what a challenge row keeps between begin and finish.
type ceremony struct {
	Session webauthn.SessionData `json:"s"`
	Name    string               `json:"n,omitempty"` // registration: the name the user gave the passkey
}

func encodeCeremony(sd *webauthn.SessionData, name string) (string, error) {
	b, err := json.Marshal(ceremony{Session: *sd, Name: name})
	return string(b), err
}

func decodeCeremony(data string) (*ceremony, error) {
	var c ceremony
	if data == "" {
		return nil, ErrMFATokenInvalid
	}
	if err := json.Unmarshal([]byte(data), &c); err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Service) logWebAuthn(what string, userID int64, err error) {
	var pe *protocol.Error
	if errors.As(err, &pe) {
		s.log.Info("webauthn: "+what+" refused", "user", userID, "type", pe.Type, "details", pe.Details, "info", pe.DevInfo)
		return
	}
	s.log.Info("webauthn: "+what+" refused", "user", userID, "err", err)
}

// verifyAssertion checks a passkey assertion of a known user against a stored
// ceremony. nil, nil means it did not verify.
func (s *Service) verifyAssertion(ctx context.Context, rp *webauthn.WebAuthn, rpID string, u *store.User, data string, credential []byte) (*Passkey, error) {
	cer, err := decodeCeremony(data)
	if errors.Is(err, ErrMFATokenInvalid) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	wu, pks, err := s.passkeyUser(ctx, u, rpID, false)
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(credential)
	if err != nil {
		s.logWebAuthn("assertion", u.ID, err)
		return nil, nil
	}
	cred, err := rp.ValidateLogin(wu, cer.Session, parsed)
	if err != nil {
		s.logWebAuthn("assertion", u.ID, err)
		return nil, nil
	}
	return s.matchPasskey(u.ID, pks, cred), nil
}

// matchPasskey finds the stored passkey for a verified credential and takes
// over its updated record. A signature counter that went backwards means two
// copies of the key exist: that use is refused.
func (s *Service) matchPasskey(userID int64, pks []*Passkey, cred *webauthn.Credential) *Passkey {
	if cred.Authenticator.CloneWarning {
		s.log.Warn("webauthn: signature counter went backwards, passkey refused", "user", userID)
		return nil
	}
	for _, pk := range pks {
		if bytes.Equal(pk.cred.ID, cred.ID) {
			pk.cred = *cred
			return pk
		}
	}
	return nil
}

func validPasskeyName(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 60 || strings.ContainsAny(name, "\r\n\x00") {
		return "", false
	}
	return name, true
}

// ---------------------------------------------------------------- registration

// BeginPasskeyRegistration starts registering a passkey for the host of the
// request. options is the PublicKeyCredentialCreationOptions for
// navigator.credentials.create; token identifies the ceremony for
// FinishPasskeyRegistration.
func (s *Service) BeginPasskeyRegistration(ctx context.Context, u *store.User, sess *store.Session, reauth, host, name string) (token string, options any, err error) {
	rp, rpID, err := s.relyingParty(host)
	if err != nil {
		return "", nil, err
	}
	name, ok := validPasskeyName(name)
	if !ok {
		return "", nil, fmt.Errorf("%w: passkey name", store.ErrInvalid)
	}
	wu, pks, err := s.passkeyUser(ctx, u, rpID, true)
	if err != nil {
		return "", nil, err
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(pks))
	for _, pk := range pks {
		exclude = append(exclude, pk.cred.Descriptor())
	}
	creation, sd, err := rp.BeginRegistration(wu,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementPreferred,
			RequireResidentKey: protocol.ResidentKeyNotRequired(),
			UserVerification:   protocol.VerificationPreferred,
		}),
		webauthn.WithExclusions(exclude),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation))
	if err != nil {
		return "", nil, err
	}
	data, err := encodeCeremony(sd, name)
	if err != nil {
		return "", nil, err
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if err := s.useReauth(ctx, tx, u, sess, reauth); err != nil {
			return err
		}
		var n, epoch int64
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM auth_passkeys WHERE user_id = ?1),
			(SELECT auth_epoch FROM users WHERE id = ?1)`, u.ID).Scan(&n, &epoch); err != nil {
			return err
		}
		if n >= maxPasskeys {
			return ErrTooManyPasskeys
		}
		token, err = s.newChallengeTx(ctx, tx, challengeRow{kind: kindPasskeyRegister, userID: u.ID, epoch: epoch,
			sessionID: sess.ID, rpID: rpID, data: data}, ceremonyTTL)
		return err
	})
	if err != nil {
		return "", nil, err
	}
	return token, creation.Response, nil
}

// FinishPasskeyRegistration verifies the authenticator's answer and stores
// the passkey. If this turns 2FA on, recovery codes are generated and
// returned (shown once), the auth epoch is bumped and the user's other web
// sessions end.
func (s *Service) FinishPasskeyRegistration(ctx context.Context, u *store.User, sess *store.Session, token, host string, credential []byte) (pk *Passkey, recoveryCodes []string, err error) {
	rp, rpID, err := s.relyingParty(host)
	if err != nil {
		return nil, nil, err
	}
	ch, err := s.takeChallenge(ctx, kindPasskeyRegister, token, false)
	if err != nil {
		return nil, nil, err
	}
	if ch.userID != u.ID || ch.sessionID != sess.ID || ch.rpID != rpID || ch.epoch != u.AuthEpoch {
		return nil, nil, ErrMFATokenInvalid
	}
	cer, err := decodeCeremony(ch.data)
	if err != nil {
		return nil, nil, err
	}
	wu, _, err := s.passkeyUser(ctx, u, rpID, false)
	if err != nil {
		return nil, nil, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(credential)
	if err != nil {
		s.logWebAuthn("registration", u.ID, err)
		return nil, nil, ErrPasskeyFailed
	}
	cred, err := rp.CreateCredential(wu, cer.Session, parsed)
	if err != nil {
		s.logWebAuthn("registration", u.ID, err)
		return nil, nil, ErrPasskeyFailed
	}
	data, err := json.Marshal(cred)
	if err != nil {
		return nil, nil, err
	}
	now := s.now()
	pk = &Passkey{UserID: u.ID, RPID: rpID, Name: cer.Name, CreatedAt: now, cred: *cred}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		var n, dup int64
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM auth_passkeys WHERE user_id = ?),
			(SELECT count(*) FROM auth_passkeys WHERE credential_id = ?)`, u.ID, cred.ID).Scan(&n, &dup); err != nil {
			return err
		}
		if dup > 0 {
			return fmt.Errorf("%w: this passkey is already registered", store.ErrExists)
		}
		if n >= maxPasskeys {
			return ErrTooManyPasskeys
		}
		wasOn, err := mfaEnabled(ctx, tx, u.ID)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO auth_passkeys (user_id, rp_id, credential_id, name, data, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
			u.ID, rpID, cred.ID, pk.Name, string(data), now.UnixMilli())
		if err != nil {
			return err
		}
		pk.ID, _ = res.LastInsertId()
		if !wasOn {
			if recoveryCodes, err = replaceRecoveryCodes(ctx, tx, u.ID); err != nil {
				return err
			}
		}
		return s.recordChange(ctx, tx, mfaChange{userID: u.ID, actorID: u.ID, action: "auth.2fa.passkey_added", change: "passkey_added",
			target: pk.Name, revoke: !wasOn, keepSession: sess.ID, detail: map[string]any{"host": rpID}})
	})
	if err != nil {
		return nil, nil, err
	}
	return pk, recoveryCodes, nil
}

// RenamePasskey changes the label of a passkey.
func (s *Service) RenamePasskey(ctx context.Context, userID, id int64, name string) error {
	name, ok := validPasskeyName(name)
	if !ok {
		return fmt.Errorf("%w: passkey name", store.ErrInvalid)
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE auth_passkeys SET name = ? WHERE id = ? AND user_id = ?`, name, id, userID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return store.ErrNotFound
		}
		return nil
	})
}

// RemovePasskey deletes one passkey. If it was the last method, this turns
// 2FA off.
func (s *Service) RemovePasskey(ctx context.Context, u *store.User, sess *store.Session, reauth string, id int64) error {
	return s.st.Write(ctx, func(tx *store.Tx) error {
		if err := s.useReauth(ctx, tx, u, sess, reauth); err != nil {
			return err
		}
		var name, rpID string
		err := tx.QueryRowContext(ctx, `DELETE FROM auth_passkeys WHERE id = ? AND user_id = ? RETURNING name, rp_id`, id, u.ID).Scan(&name, &rpID)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		} else if err != nil {
			return err
		}
		return s.recordChange(ctx, tx, mfaChange{userID: u.ID, actorID: u.ID, action: "auth.2fa.passkey_removed", change: "passkey_removed",
			target: name, revoke: true, keepSession: sess.ID, detail: map[string]any{"host": rpID}})
	})
}

// passkeysOn picks the relying party for an assertion of u's passkeys on a
// request host: the host's own if u has passkeys for it, else the first
// related one u has passkeys for. ErrNoPasskey if none is usable here.
func (s *Service) passkeysOn(ctx context.Context, u *store.User, host string) (*webauthn.WebAuthn, string, *waUser, []*Passkey, error) {
	ids := s.rpIDsFor(host)
	if len(ids) == 0 {
		return nil, "", nil, nil, ErrPasskeysUnavailable
	}
	for _, id := range ids {
		wu, pks, err := s.passkeyUser(ctx, u, id, false)
		if err != nil {
			return nil, "", nil, nil, err
		}
		if len(pks) == 0 {
			continue
		}
		rp, rpID, err := s.relyingPartyAs(host, id)
		if err != nil {
			return nil, "", nil, nil, err
		}
		return rp, rpID, wu, pks, nil
	}
	return nil, "", nil, nil, ErrNoPasskey
}

// ---------------------------------------------------------------- second factor

// BeginMFAPasskey starts a passkey assertion as the second step of a sign-in.
// options is the PublicKeyCredentialRequestOptions for
// navigator.credentials.get, listing only the user's passkeys for this host.
func (s *Service) BeginMFAPasskey(ctx context.Context, mfaToken, host string) (options any, err error) {
	if _, _, err := s.relyingParty(host); err != nil {
		return nil, err
	}
	ch, u, err := s.pendingMFA(ctx, mfaToken)
	if err != nil {
		return nil, err
	}
	rp, rpID, wu, _, err := s.passkeysOn(ctx, u, host)
	if err != nil {
		return nil, err
	}
	assertion, sd, err := rp.BeginLogin(wu, webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		return nil, err
	}
	data, err := encodeCeremony(sd, "")
	if err != nil {
		return nil, err
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE auth_challenges SET data = ?, rp_id = ? WHERE id = ? AND expires_at > ?`,
			data, rpID, ch.id, s.now().UnixMilli())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrMFATokenInvalid
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return assertion.Response, nil
}

// CompleteMFAPasskey finishes a sign-in whose second step is a passkey. See
// CompleteMFA for the result and errors.
func (s *Service) CompleteMFAPasskey(ctx context.Context, mfaToken, host string, credential []byte, c Client) (token string, sess *store.Session, u *store.User, err error) {
	undo, err := s.clientAttempt("mfa", c.IP)
	if err != nil {
		return "", nil, nil, err
	}
	if _, _, err := s.relyingParty(host); err != nil {
		undo()
		return "", nil, nil, err
	}
	ch, err := s.takeChallenge(ctx, kindMFA, mfaToken, true) // the ceremony is answered once
	if err != nil {
		return "", nil, nil, err
	}
	if u, err = s.challengeUser(ctx, ch); err != nil {
		return "", nil, nil, err
	}
	var pk *Passkey
	if s.PasskeyUsableOn(host, ch.rpID) {
		rp, rpID, err := s.relyingPartyAs(host, ch.rpID)
		if err != nil {
			undo()
			return "", nil, nil, err
		}
		if pk, err = s.verifyAssertion(ctx, rp, rpID, u, ch.data, credential); err != nil {
			undo()
			return "", nil, nil, err
		}
	}
	if pk == nil {
		return "", nil, nil, s.mfaFailed(ctx, ch, u, c, MethodPasskey)
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if err := deleteChallengeTx(ctx, tx, ch.id); err != nil {
			return err
		}
		return s.savePasskeyUse(ctx, tx, pk)
	})
	switch {
	case errors.Is(err, errFactorUsed):
		return "", nil, nil, s.mfaFailed(ctx, ch, u, c, MethodPasskey)
	case err != nil:
		undo()
		return "", nil, nil, err
	}
	undo()
	return s.finishWebLogin(ctx, u, c, "password+passkey")
}

// ---------------------------------------------------------------- passkey-first sign-in

// BeginPasskeyLogin starts a usernameless sign-in: the browser offers the
// discoverable passkeys it has for this host. No account is named, so the
// answer is the same for everyone.
//
// rpID "" is the host's own relying party; a related one
// (WebAuthnConfig.Related) offers the passkeys made on the old host.
func (s *Service) BeginPasskeyLogin(ctx context.Context, host, rpID string, c Client) (token string, options any, err error) {
	rp, rpID, err := s.relyingPartyAs(host, rpID)
	if err != nil {
		return "", nil, err
	}
	if _, ok := s.mem.take("passkey-begin:"+ClientKey(c.IP), Limit{Max: 30, Window: 5 * time.Minute}, s.now()); !ok {
		return "", nil, &RateLimitedError{RetryAfter: 5 * time.Minute}
	}
	// These challenges name no account and are capped for the whole server
	// (newChallenge): one IPv6 /48, which one person easily gets, may only
	// hold a small share of them, or it could keep the cap full for everyone.
	if a, err := netip.ParseAddr(c.IP); err == nil && a.Unmap().Is6() {
		p, _ := a.Unmap().Prefix(48)
		if _, ok := s.mem.take("passkey-begin48:"+p.String(), Limit{Max: 300, Window: 5 * time.Minute}, s.now()); !ok {
			return "", nil, &RateLimitedError{RetryAfter: 5 * time.Minute}
		}
	}
	assertion, sd, err := rp.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return "", nil, err
	}
	data, err := encodeCeremony(sd, "")
	if err != nil {
		return "", nil, err
	}
	if token, err = s.newChallenge(ctx, challengeRow{kind: kindPasskeyLogin, rpID: rpID, data: data}, ceremonyTTL); err != nil {
		return "", nil, err
	}
	return token, assertion.Response, nil
}

// CompletePasskeyLogin finishes a usernameless sign-in and opens a session.
// The passkey must have verified the user (PIN or biometry). Every refusal
// is ErrPasskeyFailed (or ErrMFATokenInvalid for a stale ceremony).
func (s *Service) CompletePasskeyLogin(ctx context.Context, token, host string, credential []byte, c Client) (sessToken string, sess *store.Session, u *store.User, err error) {
	undo, err := s.clientAttempt("passkey", c.IP)
	if err != nil {
		return "", nil, nil, err
	}
	if _, _, err := s.relyingParty(host); err != nil {
		undo()
		return "", nil, nil, err
	}
	ch, err := s.takeChallenge(ctx, kindPasskeyLogin, token, false)
	if err != nil {
		return "", nil, nil, err
	}
	cer, err := decodeCeremony(ch.data)
	if err != nil || !s.PasskeyUsableOn(host, ch.rpID) {
		return "", nil, nil, ErrPasskeyFailed
	}
	rp, rpID, err := s.relyingPartyAs(host, ch.rpID)
	if err != nil {
		return "", nil, nil, ErrPasskeyFailed
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(credential)
	if err != nil {
		s.logWebAuthn("passkey sign-in", 0, err)
		return "", nil, nil, ErrPasskeyFailed
	}
	var pks []*Passkey
	var lookupErr error // an internal failure, as opposed to "no such passkey"
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		var uid int64
		err := s.st.Reader().QueryRowContext(ctx, `SELECT user_id FROM auth_passkey_users WHERE handle = ?`, userHandle).Scan(&uid)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrPasskeyFailed
		} else if err != nil {
			lookupErr = err
			return nil, err
		}
		if u, err = s.st.UserByID(ctx, uid); errors.Is(err, store.ErrNotFound) {
			return nil, ErrPasskeyFailed
		} else if err != nil {
			lookupErr = err
			return nil, err
		}
		var wu *waUser
		if wu, pks, err = s.passkeyUser(ctx, u, rpID, false); err != nil {
			lookupErr = err
			return nil, err
		}
		return wu, nil
	}
	fail := func(reason string) (string, *store.Session, *store.User, error) {
		if u != nil {
			s.audit(ctx, store.AuditEntry{UserID: u.ID, Actor: "web", Action: "auth.login_failed", Detail: map[string]any{"method": "passkey"}})
			s.emitLogin(LoginEvent{UserID: u.ID, Login: u.Email, Protocol: "web", UserAgent: c.UserAgent, Reason: reason})
		}
		return "", nil, nil, ErrPasskeyFailed
	}
	_, cred, err := rp.ValidatePasskeyLogin(handler, cer.Session, parsed)
	if lookupErr != nil {
		undo()
		return "", nil, nil, lookupErr
	}
	if err != nil {
		s.logWebAuthn("passkey sign-in", 0, err)
		return fail("passkey_failed")
	}
	if u.Status != store.UserActive {
		return fail("suspended")
	}
	pk := s.matchPasskey(u.ID, pks, cred)
	if pk == nil {
		return fail("passkey_failed")
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error { return s.savePasskeyUse(ctx, tx, pk) })
	switch {
	case errors.Is(err, errFactorUsed):
		return fail("passkey_failed")
	case err != nil:
		undo()
		return "", nil, nil, err
	}
	undo()
	return s.finishWebLogin(ctx, u, c, "passkey")
}

// ---------------------------------------------------------------- confirming changes with a passkey

// BeginReauthPasskey starts a passkey assertion that confirms a change to
// the 2FA setup; pass the token and the browser's answer to Reauthenticate.
func (s *Service) BeginReauthPasskey(ctx context.Context, u *store.User, sess *store.Session, host string) (token string, options any, err error) {
	rp, rpID, wu, _, err := s.passkeysOn(ctx, u, host)
	if err != nil {
		return "", nil, err
	}
	assertion, sd, err := rp.BeginLogin(wu, webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		return "", nil, err
	}
	data, err := encodeCeremony(sd, "")
	if err != nil {
		return "", nil, err
	}
	token, err = s.newChallenge(ctx, challengeRow{kind: kindReauthPasskey, userID: u.ID, epoch: u.AuthEpoch, sessionID: sess.ID,
		rpID: rpID, data: data}, ceremonyTTL)
	if err != nil {
		return "", nil, err
	}
	return token, assertion.Response, nil
}

// reauthPasskey verifies the passkey part of a Reauth. nil, nil = refused.
func (s *Service) reauthPasskey(ctx context.Context, u *store.User, sess *store.Session, in Reauth, c Client) (*factorUse, error) {
	if _, _, err := s.relyingParty(c.Host); err != nil {
		return nil, err
	}
	ch, err := s.takeChallenge(ctx, kindReauthPasskey, in.PasskeyToken, false)
	if errors.Is(err, ErrMFATokenInvalid) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if ch.userID != u.ID || ch.sessionID != sess.ID || !s.PasskeyUsableOn(c.Host, ch.rpID) || ch.epoch != u.AuthEpoch {
		return nil, nil
	}
	rp, rpID, err := s.relyingPartyAs(c.Host, ch.rpID)
	if err != nil {
		return nil, err
	}
	pk, err := s.verifyAssertion(ctx, rp, rpID, u, ch.data, in.Credential)
	if err != nil || pk == nil {
		return nil, err
	}
	return &factorUse{method: MethodPasskey, apply: func(ctx context.Context, tx *store.Tx) error { return s.savePasskeyUse(ctx, tx, pk) }}, nil
}
