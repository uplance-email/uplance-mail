package aliases

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"
	"unicode"

	"uplancemail/internal/app"
	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

type service struct {
	a  *app.App
	st *store.Store
}

func (s *service) routes() {
	api := s.a.API
	api.User("GET /api/aliases", s.list)
	api.User("POST /api/aliases", s.create)
	api.User("PATCH /api/aliases/{id}", s.update)
	api.User("DELETE /api/aliases/{id}", s.remove)
}

// ---------------------------------------------------------------- DTOs

// AliasDTO is one alias of the signed-in user.
type AliasDTO struct {
	ID             int64      `json:"id"` // the address id
	Email          string     `json:"email"`
	Label          string     `json:"label"`
	Enabled        bool       `json:"enabled"`
	Received       int64      `json:"received"`
	LastReceivedAt *time.Time `json:"lastReceivedAt"` // null = never
	CreatedAt      time.Time  `json:"createdAt"`
	SendBlocked    bool       `json:"sendBlocked"` // blocked for sending after spam blocks (sendblock.go)
}

// ListDTO answers GET /api/aliases.
type ListDTO struct {
	Items         []AliasDTO `json:"items"`
	Active        int64      `json:"active"` // enabled aliases
	Limit         int64      `json:"limit"`  // -1 = unlimited
	Domains       []string   `json:"domains"`
	DefaultDomain string     `json:"defaultDomain"` // "" when no domain is offered
}

const maxLabel = 100

// ---------------------------------------------------------------- queries

const aliasCols = `a.id, a.local_part || '@' || d.name, x.label, a.enabled, x.received, x.last_received_at, x.created_at, x.send_blocked`

const aliasFrom = ` FROM aliases_aliases x JOIN addresses a ON a.id = x.address_id JOIN domains d ON d.id = a.domain_id`

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func scanAlias(row interface{ Scan(...any) error }) (AliasDTO, error) {
	var d AliasDTO
	var last, created int64
	if err := row.Scan(&d.ID, &d.Email, &d.Label, &d.Enabled, &d.Received, &last, &created, &d.SendBlocked); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return d, store.ErrNotFound
		}
		return d, err
	}
	if last > 0 {
		t := time.UnixMilli(last).UTC()
		d.LastReceivedAt = &t
	}
	d.CreatedAt = time.UnixMilli(created).UTC()
	return d, nil
}

// get returns one of the user's aliases (store.ErrNotFound for anyone else's).
func get(ctx context.Context, q queryer, userID, id int64) (AliasDTO, error) {
	return scanAlias(q.QueryRowContext(ctx, `SELECT `+aliasCols+aliasFrom+` WHERE x.address_id = ? AND x.user_id = ?`, id, userID))
}

func listFor(ctx context.Context, q queryer, userID int64) ([]AliasDTO, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+aliasCols+aliasFrom+` WHERE x.user_id = ? ORDER BY x.created_at DESC, a.id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AliasDTO{}
	for rows.Next() {
		d, err := scanAlias(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func activeCount(ctx context.Context, q queryer, userID int64) (int64, error) {
	var n int64
	err := q.QueryRowContext(ctx, `SELECT count(*)`+aliasFrom+` WHERE x.user_id = ? AND a.enabled = 1`, userID).Scan(&n)
	return n, err
}

// Counts reports a user's aliases: enabled ones and all (admin user page).
func Counts(ctx context.Context, st *store.Store, userID int64) (active, total int64, err error) {
	err = st.Reader().QueryRowContext(ctx, `SELECT count(*), coalesce(sum(a.enabled), 0)`+aliasFrom+` WHERE x.user_id = ?`, userID).
		Scan(&total, &active)
	return active, total, err
}

// Issued reports whether email was ever handed out as an alias (live or
// deleted): such an address is never available again. A "+tag" form counts
// as the alias itself (store.BaseAddress: it is delivered to the alias).
func Issued(ctx context.Context, st *store.Store, email string) (bool, error) {
	base, err := store.BaseAddress(email)
	if err != nil {
		return false, nil
	}
	var one int
	err = st.Reader().QueryRowContext(ctx, `SELECT 1 FROM aliases_issued WHERE email = ?`, base).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// Emails returns the addresses (lower case) of a user's aliases, enabled or
// not, so compose and sending can treat a hide-my-email From differently:
// nothing that goes out from one may name the account or its key. Look an
// address up by its store.BaseAddress: "alias+tag@" is the alias too.
func Emails(ctx context.Context, st *store.Store, userID int64) (map[string]bool, error) {
	rows, err := st.Reader().QueryContext(ctx, `SELECT a.local_part || '@' || d.name`+aliasFrom+` WHERE x.user_id = ?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			return nil, err
		}
		out[strings.ToLower(e)] = true
	}
	return out, rows.Err()
}

// IsAlias reports whether email is a live hide-my-email alias (of anyone),
// with or without a "+tag" (store.BaseLocalPart, as delivery strips it).
func IsAlias(ctx context.Context, st *store.Store, email string) (bool, error) {
	local, domain, err := store.SplitAddress(email)
	if err != nil {
		return false, nil
	}
	var one int
	err = st.Reader().QueryRowContext(ctx, `SELECT 1`+aliasFrom+` WHERE lower(a.local_part) = ? AND lower(d.name) = ?`,
		store.BaseLocalPart(local), domain).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// States of a hide-my-email alias a message was delivered to (Delivered).
const (
	StateActive   = "active"
	StateDisabled = "disabled" // turned off: no longer a send-as identity
	StateDeleted  = "deleted"  // gone; aliases_issued keeps the address
)

// Delivered answers, for addresses mail reached userID at (messages.
// delivered_to: lower case, no +tag), which are or were hide-my-email
// aliases, and in what state; other addresses are absent. A disabled or
// deleted alias is no longer an identity, so a reply must not quietly go
// out from the account address instead (docs/ARCHITECTURE.md 5b). One
// query for all of them: the list pages call it once per page.
func Delivered(ctx context.Context, st *store.Store, userID int64, emails []string) (map[string]string, error) {
	out := map[string]string{}
	seen := map[string]bool{}
	args := []any{userID}
	for _, e := range emails {
		if e != "" && !seen[e] {
			seen[e] = true
			args = append(args, e)
		}
	}
	if len(args) == 1 {
		return out, nil
	}
	// aliases_issued has no owner: the mail was delivered to userID, and an
	// issued address is never given to anyone else, so it was userID's.
	rows, err := st.Reader().QueryContext(ctx, `SELECT i.email, (SELECT a.enabled`+aliasFrom+`
			WHERE x.user_id = ? AND a.local_part || '@' || d.name = i.email)
		FROM aliases_issued i WHERE i.email IN (?`+strings.Repeat(", ?", len(args)-2)+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var email string
		var enabled sql.NullBool
		if err := rows.Scan(&email, &enabled); err != nil {
			return nil, err
		}
		switch {
		case !enabled.Valid:
			out[email] = StateDeleted
		case enabled.Bool:
			out[email] = StateActive
		default:
			out[email] = StateDisabled
		}
	}
	return out, rows.Err()
}

// ErrAliasLost refuses an answer or forward from the account to a message
// that reached a hide-my-email alias that is disabled or deleted.
var ErrAliasLost = httpapi.Conflict("alias_lost",
	"This message reached (or was sent from) a hide-my-email alias that is disabled or deleted. Choose another sender: an answer from your account address would show who is behind the alias.")

// CheckReplyFrom refuses (ErrAliasLost) to answer or forward a message that
// reached one of u's hide-my-email aliases that is now disabled or deleted
// with an empty From (the default identity) or u's own account address: the
// recipient would learn who is behind the alias (docs/ARCHITECTURE.md 5b).
// refs are web message ids (reply, forward; 0 = none). A message without a
// recorded delivered-to address (u's own Sent mail, IMAP APPEND, mail older
// than the column) is checked by its From instead (FromState): a follow-up
// on mail u sent from an alias that is now disabled, or on u's own Sent or
// Drafts mail whose From is no current identity of u's ("gone", e.g. an
// alias since deleted), is refused the same way.
func CheckReplyFrom(ctx context.Context, st *store.Store, u *store.User, from string, refs ...int64) error {
	if from = strings.TrimSpace(from); from != "" {
		a, err := mail.ParseAddress(from)
		if err != nil {
			return nil // the sender check reports it
		}
		fb, err1 := store.BaseAddress(a.Address)
		ub, err2 := store.BaseAddress(u.Email)
		if err1 != nil || err2 != nil || !strings.EqualFold(fb, ub) {
			return nil
		}
	}
	var emails []string
	for _, id := range refs {
		if id == 0 {
			continue
		}
		m, err := st.MessageByID(ctx, u.ID, id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return err
		}
		if m.DeliveredTo != "" {
			emails = append(emails, m.DeliveredTo)
			continue
		}
		if state, err := FromState(ctx, st, u, m); err != nil {
			return err
		} else if state != "" && state != StateActive {
			return ErrAliasLost
		}
	}
	states, err := Delivered(ctx, st, u.ID, emails)
	if err != nil {
		return err
	}
	for _, s := range states {
		if s != StateActive {
			return ErrAliasLost
		}
	}
	return nil
}

// SentFrom answers, for the From of a message userID has without a
// delivered-to address (their own Sent mail, mostly), whether it is one of
// their hide-my-email aliases, and in what state (active or disabled); ""
// when it is not. Unlike Delivered it never answers "deleted": a From is
// whatever the message says (IMAP APPEND takes any), and aliases_issued
// records no owner, so "deleted" would tell the user that some address was
// once someone's hide-my-email alias. Sent mail from one of their own deleted
// aliases is covered by FromState instead ("gone").
func SentFrom(ctx context.Context, st *store.Store, userID int64, from string) (string, error) {
	base, err := store.BaseAddress(from)
	if err != nil {
		return "", nil
	}
	states, err := Delivered(ctx, st, userID, []string{base})
	if err != nil {
		return "", err
	}
	if state := states[base]; state != StateDeleted {
		return state, nil
	}
	return "", nil
}

// StateGone (FromState only): u's own Sent or Drafts mail whose From is no
// current identity of u's, e.g. a hide-my-email alias u has since deleted.
const StateGone = "gone"

// FromState answers, for a message of u's without a delivered-to address,
// how its From stands for a follow-up (reply, forward): SentFrom's "active"
// or "disabled" for one of u's own aliases; StateGone when the message is in
// u's Sent or Drafts mailbox and its From (base address) is neither u's
// account address nor a current send-as identity of u's; "" otherwise
// (inbound mail in other mailboxes keeps the header fallback). "gone"
// depends only on u's own current identities, never on aliases_issued or
// other users: a forged From in an appended message reads "gone" for any
// address that is not u's, alias or not, so it tells nothing about who an
// address belonged to (docs/ARCHITECTURE.md 5b).
func FromState(ctx context.Context, st *store.Store, u *store.User, m *store.Message) (string, error) {
	if m.DeliveredTo != "" {
		return "", nil
	}
	state, err := SentFrom(ctx, st, u.ID, m.FromAddr)
	if err != nil || state != "" {
		return state, err
	}
	mb, err := st.MailboxByID(ctx, u.ID, m.MailboxID)
	if err != nil {
		return "", err
	}
	if mb.SpecialUse != store.SpecialSent && mb.SpecialUse != store.SpecialDrafts {
		return "", nil
	}
	base, err := store.BaseAddress(m.FromAddr)
	if err != nil {
		return StateGone, nil
	}
	if ub, err := store.BaseAddress(u.Email); err == nil && strings.EqualFold(base, ub) {
		return "", nil
	}
	if ok, err := st.CanSendAs(ctx, u.ID, base); err != nil || ok {
		return "", err
	}
	return StateGone, nil
}

// AddressIDs returns the address ids of a user's aliases, so other address
// lists can tell them apart from ordinary aliases.
func AddressIDs(ctx context.Context, st *store.Store, userID int64) (map[int64]bool, error) {
	rows, err := st.Reader().QueryContext(ctx, `SELECT address_id FROM aliases_aliases WHERE user_id = ?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// hiddenWhere matches the address rows (a, joined with its domain d) that are
// hide-my-email aliases: a live alias row, or an issued address (the trigger
// aliases_issued_guard keeps any other row from taking one).
const hiddenWhere = `(a.id IN (SELECT address_id FROM aliases_aliases) OR a.local_part || '@' || d.name IN (SELECT email FROM aliases_issued))`

// HiddenWhere is hiddenWhere for other modules' address queries (a joined
// with its domain d) that must treat hide-my-email aliases apart.
const HiddenWhere = hiddenWhere

// HiddenOn returns the address ids of the hide-my-email aliases on a domain.
// The domain address APIs leave them out for everyone, global admins
// included: only the owner manages them, through /api/aliases
// (docs/ARCHITECTURE.md 5b).
func HiddenOn(ctx context.Context, st *store.Store, domainID int64) (map[int64]bool, error) {
	rows, err := st.Reader().QueryContext(ctx, `SELECT a.id FROM addresses a JOIN domains d ON d.id = a.domain_id
		WHERE a.domain_id = ? AND `+hiddenWhere, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// HiddenCount counts the hide-my-email aliases on a domain (HiddenOn).
func HiddenCount(ctx context.Context, st *store.Store, domainID int64) (int64, error) {
	var n int64
	err := st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM addresses a JOIN domains d ON d.id = a.domain_id
		WHERE a.domain_id = ? AND `+hiddenWhere, domainID).Scan(&n)
	return n, err
}

// IsHidden reports whether address row id is a hide-my-email alias (HiddenOn).
func IsHidden(ctx context.Context, st *store.Store, id int64) (bool, error) {
	var one int
	err := st.Reader().QueryRowContext(ctx, `SELECT 1 FROM addresses a JOIN domains d ON d.id = a.domain_id
		WHERE a.id = ? AND `+hiddenWhere, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// ---------------------------------------------------------------- limits

func settingInt(ctx context.Context, st *store.Store, key string, def int64) int64 {
	if v, ok, err := st.GetSetting(ctx, key); err == nil && ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n >= store.Unlimited {
			return n
		}
	}
	return def
}

// AllMaxActive returns the cap of every tier that has its own, and the cap of
// the others (setting aliases.max_active, default 50). -1 = unlimited.
func AllMaxActive(ctx context.Context, st *store.Store) (map[int64]int64, int64, error) {
	rows, err := st.Reader().QueryContext(ctx, `SELECT tier_id, max_active FROM aliases_tier_limits`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var id, n int64
		if err := rows.Scan(&id, &n); err != nil {
			return nil, 0, err
		}
		out[id] = n
	}
	return out, settingInt(ctx, st, SettingMaxActive, DefaultMaxActive), rows.Err()
}

// SetMaxActive stores the cap of a tier (-1 = unlimited).
func SetMaxActive(ctx context.Context, st *store.Store, tierID, n int64) error {
	if n < store.Unlimited {
		return fmt.Errorf("%w: max aliases must be -1 (unlimited) or >= 0", store.ErrInvalid)
	}
	return st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO aliases_tier_limits (tier_id, max_active) VALUES (?, ?)
			ON CONFLICT (tier_id) DO UPDATE SET max_active = excluded.max_active`, tierID, n)
		if err != nil && strings.Contains(err.Error(), "FOREIGN KEY") {
			return fmt.Errorf("%w: tier", store.ErrNotFound)
		}
		return err
	})
}

// MaxActive is the cap of one user (by their tier).
func MaxActive(ctx context.Context, st *store.Store, u *store.User) (int64, error) {
	var n int64
	// The effective tier: a plan grant raises the cap (store/grants.go).
	tierID, err := st.EffectiveTierID(ctx, u.ID)
	if err != nil {
		return 0, err
	}
	err = st.Reader().QueryRowContext(ctx, `SELECT max_active FROM aliases_tier_limits WHERE tier_id = ?`, tierID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return settingInt(ctx, st, SettingMaxActive, DefaultMaxActive), nil
	}
	return n, err
}

func errLimit(limit int64) error {
	return httpapi.Conflict("alias_limit", fmt.Sprintf("You can have at most %d active aliases. Disable or delete one first.", limit))
}

// takeRate counts one creation against the per-user hourly and daily limits
// (memory only). undo gives the attempt back when the creation fails.
func (s *service) takeRate(ctx context.Context, userID int64) (undo func(), err error) {
	var undos []func()
	undo = func() {
		for _, u := range undos {
			u()
		}
	}
	for _, l := range []struct {
		name string
		lim  auth.Limit
	}{
		{"hour", auth.Limit{Max: int(settingInt(ctx, s.st, SettingCreatePerHour, DefaultCreatePerHour)), Window: time.Hour}},
		{"day", auth.Limit{Max: int(settingInt(ctx, s.st, SettingCreatePerDay, DefaultCreatePerDay)), Window: 24 * time.Hour}},
	} {
		if l.lim.Max < 0 {
			continue // unlimited
		}
		u, ok := s.a.Auth.Take("aliases:create:"+l.name+":"+strconv.FormatInt(userID, 10), l.lim)
		if !ok {
			undo()
			return nil, &auth.RateLimitedError{RetryAfter: l.lim.Window}
		}
		undos = append(undos, u)
	}
	return undo, nil
}

// ---------------------------------------------------------------- domains

// domains are the platform domains aliases may be created on (verified;
// restricted by aliases.domains when set), sorted by name.
func (s *service) domains(ctx context.Context) ([]*store.Domain, error) {
	var allow map[string]bool
	if v, ok, err := s.st.GetSetting(ctx, SettingDomains); err == nil && ok && strings.TrimSpace(v) != "" {
		var names []string
		if json.Unmarshal([]byte(v), &names) == nil {
			allow = map[string]bool{}
			for _, n := range names {
				allow[strings.ToLower(strings.TrimSpace(n))] = true
			}
		}
	}
	all, err := s.st.ListDomains(ctx, 0)
	if err != nil {
		return nil, err
	}
	var out []*store.Domain
	for _, d := range all {
		if d.Kind == store.DomainPlatform && d.Verified() && (allow == nil || allow[d.Name]) {
			out = append(out, d)
		}
	}
	return out, nil
}

// pickDomain chooses the domain of a new alias: the requested one, else the
// domain of the user's own address when it is offered, else the first.
func pickDomain(list []*store.Domain, want, userEmail string) (*store.Domain, error) {
	want = strings.ToLower(strings.TrimSpace(want))
	if want != "" {
		for _, d := range list {
			if d.Name == want {
				return d, nil
			}
		}
		return nil, httpapi.Invalid(map[string]string{"domain": "Aliases cannot be created on this domain."})
	}
	if len(list) == 0 {
		return nil, httpapi.Conflict("no_alias_domain", "No domain is available for aliases.")
	}
	if _, own, err := store.SplitAddress(userEmail); err == nil {
		for _, d := range list {
			if d.Name == own {
				return d, nil
			}
		}
	}
	return list[0], nil
}

// ---------------------------------------------------------------- generation

func randInt(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return int(v.Int64())
}

// generateLocal returns a random readable local part, e.g. quiet.river.4821.
func generateLocal() string {
	return fmt.Sprintf("%s.%s.%04d", adjectives[randInt(len(adjectives))], nouns[randInt(len(nouns))], randInt(10000))
}

// reserved reports whether the local part, or one of its dot-separated
// words, is a reserved name (admin, postmaster, ...).
func (s *service) reserved(ctx context.Context, local string) (bool, error) {
	for _, p := range append([]string{local}, strings.Split(local, ".")...) {
		if ok, err := s.st.IsReservedName(ctx, p); err != nil || ok {
			return ok, err
		}
	}
	return false, nil
}

func cleanLabel(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len([]rune(s)) > maxLabel {
		return "", httpapi.Invalid(map[string]string{"label": fmt.Sprintf("At most %d characters.", maxLabel)})
	}
	if strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return "", httpapi.Invalid(map[string]string{"label": "No line breaks or control characters."})
	}
	return s, nil
}

// createAttempts bounds the retries on a taken address (practically never
// more than one is needed: 164 million addresses per domain).
const createAttempts = 8

// createAlias makes a new alias with a generated address for the user on d.
// It enforces the cap and the reserved names, not the rate limit.
func (s *service) createAlias(ctx context.Context, u *store.User, d *store.Domain, label string) (AliasDTO, error) {
	limit, err := MaxActive(ctx, s.st, u)
	if err != nil {
		return AliasDTO{}, err
	}
	strikes := settingInt(ctx, s.st, SettingStrikeLimit, DefaultStrikeLimit)
	for range createAttempts {
		local := generateLocal()
		if !store.ValidNewLocalPart(local) {
			continue
		}
		if bad, err := s.reserved(ctx, local); err != nil {
			return AliasDTO{}, err
		} else if bad {
			continue
		}
		// On a paired domain the partner name must be free too: the store
		// refuses one that is in use, this also skips one issued before.
		if partner := s.st.PartnerAddressOf(local + "@" + d.Name); partner != "" {
			if issued, err := Issued(ctx, s.st, partner); err != nil {
				return AliasDTO{}, err
			} else if issued {
				continue
			}
		}
		var out AliasDTO
		err := s.st.Write(ctx, func(tx *store.Tx) error {
			if err := checkStrikes(ctx, tx, strikes, u.ID); err != nil {
				return err
			}
			if limit != store.Unlimited {
				n, err := activeCount(ctx, tx, u.ID)
				if err != nil {
					return err
				}
				if n >= limit {
					return errLimit(limit)
				}
			}
			a, err := tx.CreateAddress(ctx, store.CreateAddressParams{DomainID: d.ID, LocalPart: local, Kind: store.AddressAlias, UserID: u.ID})
			if err != nil {
				return err
			}
			now := tx.Now()
			if _, err := tx.ExecContext(ctx, `INSERT INTO aliases_aliases (address_id, user_id, label, created_at) VALUES (?, ?, ?, ?)`,
				a.ID, u.ID, label, now); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO aliases_issued (email) VALUES (?)`, a.Email()); err != nil {
				return err
			}
			// No display name: the real name would undo the point of the alias.
			if err := tx.SaveIdentity(ctx, &store.Identity{UserID: u.ID, Email: a.Email()}); err != nil && !errors.Is(err, store.ErrExists) {
				return err
			}
			out, err = get(ctx, tx, u.ID, a.ID)
			return err
		})
		if errors.Is(err, store.ErrExists) {
			continue // taken now or issued before: draw again
		}
		return out, err
	}
	return AliasDTO{}, errors.New("aliases: no free address after several attempts")
}

// setEnabled turns an alias on or off, together with its identity.
func (s *service) setEnabled(ctx context.Context, u *store.User, id int64, on bool) error {
	limit, err := MaxActive(ctx, s.st, u)
	if err != nil {
		return err
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		cur, err := get(ctx, tx, u.ID, id)
		if err != nil || cur.Enabled == on {
			return err
		}
		if on && limit != store.Unlimited {
			n, err := activeCount(ctx, tx, u.ID)
			if err != nil {
				return err
			}
			if n >= limit {
				return errLimit(limit)
			}
		}
		if err := tx.SetAddressEnabled(ctx, id, on); err != nil {
			return err
		}
		if !on {
			return tx.RemoveIdentityAddress(ctx, u.ID, cur.Email)
		}
		if err := tx.SaveIdentity(ctx, &store.Identity{UserID: u.ID, Email: cur.Email}); err != nil && !errors.Is(err, store.ErrExists) {
			return err
		}
		return nil
	})
}

// deleteAlias removes an alias and its identity. aliases_issued keeps the
// address, so it is never handed out or registered again.
func (s *service) deleteAlias(ctx context.Context, u *store.User, id int64) error {
	return s.st.Write(ctx, func(tx *store.Tx) error {
		cur, err := get(ctx, tx, u.ID, id)
		if err != nil {
			return err
		}
		if err := tx.RemoveIdentityAddress(ctx, u.ID, cur.Email); err != nil {
			return err
		}
		return tx.DeleteAddress(ctx, id) // cascades to aliases_aliases
	})
}

// countReceipt is the delivery.ReceiptHook: one more message on the alias
// rcpt (a "+tag" counts for its base), if rcpt is one of userID's aliases.
func countReceipt(ctx context.Context, tx *store.Tx, userID int64, rcpt string) error {
	local, domain, err := store.SplitAddress(rcpt)
	if err != nil {
		return nil
	}
	if i := strings.IndexByte(local, '+'); i > 0 {
		local = local[:i]
	}
	_, err = tx.ExecContext(ctx, `UPDATE aliases_aliases SET received = received + 1, last_received_at = ?
		WHERE user_id = ? AND address_id = (SELECT a.id FROM addresses a JOIN domains d ON d.id = a.domain_id
			WHERE d.name = ? AND a.local_part = ?)`, tx.Now(), userID, domain, local)
	return err
}

// ---------------------------------------------------------------- handlers

func (s *service) list(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	items, err := listFor(ctx, s.st.Reader(), u.ID)
	if err != nil {
		return err
	}
	limit, err := MaxActive(ctx, s.st, u)
	if err != nil {
		return err
	}
	out := ListDTO{Items: items, Limit: limit, Domains: []string{}}
	for _, a := range items {
		if a.Enabled {
			out.Active++
		}
	}
	doms, err := s.domains(ctx)
	if err != nil {
		return err
	}
	for _, d := range doms {
		out.Domains = append(out.Domains, d.Name)
	}
	if d, err := pickDomain(doms, "", u.Email); err == nil {
		out.DefaultDomain = d.Name
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

type createInput struct {
	Label  string `json:"label"`
	Domain string `json:"domain"`
}

func (s *service) create(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var in createInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	label, err := cleanLabel(in.Label)
	if err != nil {
		return err
	}
	doms, err := s.domains(ctx)
	if err != nil {
		return err
	}
	d, err := pickDomain(doms, in.Domain, u.Email)
	if err != nil {
		return err
	}
	undo, err := s.takeRate(ctx, u.ID)
	if err != nil {
		return err
	}
	a, err := s.createAlias(ctx, u, d, label)
	if err != nil {
		undo()
		return err
	}
	httpapi.JSON(w, http.StatusCreated, a)
	return nil
}

type updateInput struct {
	Label   *string `json:"label"`
	Enabled *bool   `json:"enabled"`
}

func (s *service) update(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in updateInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if in.Label != nil {
		label, err := cleanLabel(*in.Label)
		if err != nil {
			return err
		}
		err = s.st.Write(ctx, func(tx *store.Tx) error {
			res, err := tx.ExecContext(ctx, `UPDATE aliases_aliases SET label = ? WHERE address_id = ? AND user_id = ?`, label, id, u.ID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return store.ErrNotFound
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	if in.Enabled != nil {
		if err := s.setEnabled(ctx, u, id, *in.Enabled); err != nil {
			return err
		}
	}
	a, err := get(ctx, s.st.Reader(), u.ID, id)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, a)
	return nil
}

func (s *service) remove(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	if err := s.deleteAlias(ctx, httpapi.UserFrom(ctx), id); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}
