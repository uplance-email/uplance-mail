package discord

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/keyring"
	"uplancemail/internal/store"
)

// roleConfig is the role part of the settings. Every id is a snowflake or
// "" (not given); the settings route keeps them apart from each other.
type roleConfig struct {
	verified, early          string
	team, moderator, support string // after users.staff_role
	count                    int64
}

// ids lists the configured role ids: the only roles this feature gives or
// takes (besides retired ones).
func (rc roleConfig) ids() []string {
	var out []string
	for _, r := range []string{rc.verified, rc.early, rc.team, rc.moderator, rc.support} {
		if r != "" {
			out = append(out, r)
		}
	}
	return out
}

// uses reports whether id is one of the configured role ids.
func (rc roleConfig) uses(id string) bool {
	return id != "" && slices.Contains(rc.ids(), id)
}

// hasStaff reports whether any team role is configured.
func (rc roleConfig) hasStaff() bool { return rc.team != "" || rc.moderator != "" || rc.support != "" }

// staffRole is the role id for a staff role: owner and admin share "Team".
func (rc roleConfig) staffRole(role string) string {
	switch role {
	case store.RoleOwner, store.RoleAdmin:
		return rc.team
	case store.RoleModerator:
		return rc.moderator
	case store.RoleSupport:
		return rc.support
	}
	return ""
}

func (s *service) setting(ctx context.Context, key string) string {
	v, ok, err := s.st.GetSetting(ctx, key)
	if err != nil || !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

func (s *service) enabled(ctx context.Context) bool { return s.setting(ctx, SettingEnabled) == "1" }

// available: users may link now.
func (s *service) available(ctx context.Context) bool { return s.cfg.ok() && s.enabled(ctx) }

func (s *service) roles(ctx context.Context) roleConfig {
	id := func(key string) string {
		if v := s.setting(ctx, key); snowflake(v) {
			return v
		}
		return ""
	}
	rc := roleConfig{verified: id(SettingRoleVerified), early: id(SettingRoleEarly), team: id(SettingRoleTeam),
		moderator: id(SettingRoleModerator), support: id(SettingRoleSupport), count: DefaultEarlyCount}
	if n, err := strconv.ParseInt(s.setting(ctx, SettingEarlyCount), 10, 64); err == nil && n >= 0 {
		rc.count = n
	}
	return rc
}

// ---------------------------------------------------------------- ranking

// refreshExcluded records the accounts that are not people. The register is
// only ever added to, so the ranks of later accounts never move.
func (s *service) refreshExcluded(ctx context.Context) error {
	ids := map[int64]bool{}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id FROM users
		WHERE instr(email, '@') > 1 AND lower(substr(email, 1, instr(email, '@') - 1)) IN (SELECT name FROM reserved_names)`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids[id] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, addr := range s.serviceAddresses(ctx) {
		if u, err := s.st.UserByEmail(ctx, addr); err == nil {
			ids[u.ID] = true
		}
	}
	if len(ids) == 0 {
		return nil
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		for id := range ids {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO discord_excluded (user_id) VALUES (?)`, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// serviceAddresses are the mailboxes machines and the team read, the same
// list that is exempt from account keys (keyring.ExemptDMARC): the DMARC
// report mailboxes and the support addresses.
func (s *service) serviceAddresses(ctx context.Context) []string {
	var out []string
	if v := s.setting(ctx, "dmarcreports.mailboxes"); v != "" {
		var addrs []string
		if json.Unmarshal([]byte(v), &addrs) == nil {
			out = append(out, addrs...)
		}
	}
	support := keyring.SupportDefaultAddresses
	if v, ok, err := s.st.GetSetting(ctx, keyring.SupportAddressesSetting); err == nil && ok {
		var addrs []string
		if json.Unmarshal([]byte(v), &addrs) == nil {
			support = addrs
		}
	}
	return append(out, support...)
}

// member is a linked account with its place in the ranking.
type member struct {
	userID    int64
	discordID string
	rank      int64  // 1 = the first account ever created
	excluded  bool   // not a person: never an early adopter
	staff     string // staff role while the account is active, else ""
	synced    string // discord_links.staff_synced
}

// staffSQL is a linked member's staff role as it counts for Discord: none
// for a suspended account, and none while the staff two-factor rule keeps
// the member out of the staff routes (docs/TEAM.md: an ordinary user until
// they enroll), else someone with only a team member's password could link
// their own Discord account and get the role. The same test as
// auth.Service.AdminAccess: the setting auth.SettingRequireAdminMFA is "1"
// and the user has no second factor (auth.mfaEnabled: a confirmed
// authenticator app or a passkey). Every Go path reads member.staff from
// here, and the minute's staff sync compares it with staff_synced, so 2FA
// turned on or off and the setting switched take effect within a minute.
const staffSQL = `CASE WHEN u.staff_role = '' THEN ''
	WHEN u.status = 'active' AND ` + auth.StaffAccessSQL + ` THEN u.staff_role ELSE '' END`

const memberSQL = `SELECT l.user_id, l.discord_user_id,
	l.user_id - (SELECT count(*) FROM discord_excluded e WHERE e.user_id < l.user_id),
	EXISTS (SELECT 1 FROM discord_excluded e WHERE e.user_id = l.user_id),
	` + staffSQL + `, l.staff_synced
	FROM discord_links l JOIN users u ON u.id = l.user_id`

func scanMember(row interface{ Scan(...any) error }) (*member, error) {
	var m member
	if err := row.Scan(&m.userID, &m.discordID, &m.rank, &m.excluded, &m.staff, &m.synced); err != nil {
		return nil, err
	}
	return &m, nil
}

// memberOf returns the user's link, or nil.
func (s *service) memberOf(ctx context.Context, userID int64) (*member, error) {
	m, err := scanMember(s.st.Reader().QueryRowContext(ctx, memberSQL+` WHERE l.user_id = ?`, userID))
	if errors.Is(err, errNoRows) {
		return nil, nil
	}
	return m, err
}

// want lists the role ids the member should have, and the configured ones
// they should not. Nothing is in both, even with settings written around
// the route's checks.
func (rc roleConfig) want(m *member) (add, drop []string) {
	if rc.verified != "" {
		add = append(add, rc.verified)
	}
	if rc.early != "" && !m.excluded && m.rank <= rc.count {
		add = append(add, rc.early)
	}
	if mine := rc.staffRole(m.staff); mine != "" && !slices.Contains(add, mine) {
		add = append(add, mine)
	}
	for _, r := range []string{rc.early, rc.team, rc.moderator, rc.support} {
		if r != "" && !slices.Contains(add, r) && !slices.Contains(drop, r) {
			drop = append(drop, r)
		}
	}
	return add, drop
}

// grantedKinds names the roles the member has by the rules ("verified",
// "early_adopter"), for the settings page.
func (rc roleConfig) grantedKinds(m *member) []string {
	out := []string{}
	if rc.verified != "" {
		out = append(out, "verified")
	}
	if rc.early != "" && !m.excluded && m.rank <= rc.count {
		out = append(out, "early_adopter")
	}
	// The team role, named by kind: team (owner, admin), moderator, support.
	if rc.staffRole(m.staff) != "" {
		switch m.staff {
		case store.RoleOwner, store.RoleAdmin:
			out = append(out, "team")
		case store.RoleModerator, store.RoleSupport:
			out = append(out, m.staff)
		}
	}
	return out
}

// applyRoles makes one member's roles match: have lists the roles they hold
// now (nil = unknown, then every change is sent).
func (s *service) applyRoles(ctx context.Context, discordID string, add, drop []string, have []string) (changed bool, err error) {
	held := map[string]bool{}
	for _, r := range have {
		held[r] = true
	}
	known := have != nil
	// The role id names the role a refusal is about (the bot's role must be
	// above it); it is no secret and no person's id.
	for _, r := range add {
		if known && held[r] {
			continue
		}
		if err := s.cl.addRole(ctx, discordID, r); err != nil {
			return changed, fmt.Errorf("role %s: %w", r, err)
		}
		changed = true
		s.wait(ctx)
	}
	for _, r := range drop {
		if known && !held[r] {
			continue
		}
		if err := s.cl.removeRole(ctx, discordID, r); err != nil && !gone(err) {
			return changed, fmt.Errorf("role %s: %w", r, err)
		}
		changed = true
		s.wait(ctx)
	}
	return changed, nil
}

// syncMember makes one linked member's roles match the rules, retired ids
// taken back too. The roles held are read first, so only the differences
// are sent. Done (or the member left the guild): discord_links.staff_synced
// records the staff role it was done for.
func (s *service) syncMember(ctx context.Context, rc roleConfig, retired []string, m *member) (changed bool, err error) {
	add, drop := rc.want(m)
	for _, r := range retired {
		if !rc.uses(r) {
			drop = append(drop, r)
		}
	}
	have, err := s.cl.memberRoles(ctx, m.discordID)
	s.wait(ctx)
	if err == nil {
		changed, err = s.applyRoles(ctx, m.discordID, add, drop, have)
	}
	if err == nil || gone(err) {
		s.markStaff(ctx, m)
	}
	return changed, err
}

// markStaff records that m's roles match their staff role (m.staff); an
// earlier refusal of the member no longer waits.
func (s *service) markStaff(ctx context.Context, m *member) {
	s.mu.Lock()
	delete(s.staffWait, m.userID)
	s.mu.Unlock()
	if m.synced == m.staff {
		return
	}
	if err := s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE discord_links SET staff_synced = ? WHERE user_id = ? AND discord_user_id = ?`,
			m.staff, m.userID, m.discordID)
		return err
	}); err != nil {
		s.log.Warn("discord: staff sync not recorded", "err", err)
		return
	}
	m.synced = m.staff
}

// ---------------------------------------------------------------- staff

// staffBatch is the most members one staff sync looks at (the rest wait for
// the next tick).
const staffBatch = 100

// syncStaff matches the roles of the linked members whose staff role (or
// account status) changed since their roles were last matched. Woken by
// store.EventRoleChanged and run every minute. A member Discord refuses
// waits (exponential back-off, like the unlink queue) and the refusal is
// shown on the admin page; a 429 stops the batch. While linking is switched
// off nothing is granted, but a team role no longer due is still taken back:
// losing a role must not wait for the switch.
func (s *service) syncStaff(ctx context.Context) {
	if !s.cfg.ok() {
		return
	}
	rows, err := s.st.Reader().QueryContext(ctx, memberSQL+` WHERE l.staff_synced <> `+staffSQL+
		` ORDER BY l.user_id LIMIT ?`, staffBatch)
	if err != nil {
		s.log.Warn("discord: staff roles unreadable", "err", err)
		return
	}
	var members []*member
	due := map[int64]bool{}
	for rows.Next() {
		if m, err := scanMember(rows); err == nil {
			members = append(members, m)
			due[m.userID] = true
		}
	}
	if err := rows.Close(); err == nil && rows.Err() == nil && len(members) < staffBatch {
		// A member no longer due (role changed back, link ended) waits no
		// more: the list is complete.
		s.mu.Lock()
		for id := range s.staffWait {
			if !due[id] {
				delete(s.staffWait, id)
			}
		}
		s.mu.Unlock()
	}
	if len(members) == 0 {
		return
	}
	rc := s.roles(ctx)
	retired, err := s.retiredRoles(ctx)
	if err != nil {
		s.log.Warn("discord: staff roles unreadable", "err", err)
		return
	}
	enabled := s.enabled(ctx)
	var (
		tried, failures int
		firstFail       error
	)
	for _, m := range members {
		if ctx.Err() != nil {
			return
		}
		s.mu.Lock()
		w, waiting := s.staffWait[m.userID]
		s.mu.Unlock()
		if waiting && s.now().Before(w.next) {
			continue
		}
		tried++
		var err error
		switch {
		case !rc.hasStaff():
			s.markStaff(ctx, m) // no team role configured: nothing to send
		case enabled:
			_, err = s.syncMember(ctx, rc, retired, m)
		default:
			_, drop := rc.want(m)
			if err = s.takeBack(ctx, m.discordID, drop); err == nil {
				s.markStaff(ctx, m) // the resync after switching on grants the rest
			}
		}
		if err == nil || gone(err) {
			continue
		}
		if backingOff(err) {
			break // the client is blocked: the next tick tries again
		}
		failures++
		if firstFail == nil {
			firstFail = err
		}
		s.mu.Lock()
		w.attempts++
		w.next = s.now().Add(unlinkBackoff(w.attempts))
		s.staffWait[m.userID] = w
		s.mu.Unlock()
	}
	if failures > 0 {
		s.log.Warn("discord: staff roles not synced", "failed", failures, "reason", s.cl.redact(firstFail.Error()))
		s.noteRoleError(ctx, sourceStaff, firstFail)
	} else if tried > 0 && s.staffWaiting() == 0 {
		s.clearRoleError(ctx, sourceStaff)
	}
}

// staffWaiting counts the members whose staff sync waits after a refusal.
func (s *service) staffWaiting() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.staffWait)
}

// Where a refusal shown on the admin page happened (roleError.Source).
const (
	sourceLink   = "link"   // the roles given when an account was linked
	sourceStaff  = "staff"  // a team role after a staff role change
	sourceUnlink = "unlink" // taking the roles back after a link ended
)

// roleError is the last refused role change outside a resync, for the admin
// page. A clean resync clears it, a clean staff sync its own. No Discord
// user id, no secret (redacted); a role id names the role refused.
type roleError struct {
	At        time.Time `json:"at"`
	Source    string    `json:"source"`
	Error     string    `json:"error"`
	Forbidden bool      `json:"forbidden"` // 403: the bot's role is below the role, or it lacks Manage Roles
}

func (s *service) noteRoleError(ctx context.Context, source string, err error) {
	b, jerr := json.Marshal(roleError{At: s.now().UTC(), Source: source, Error: s.cl.redact(err.Error()), Forbidden: forbidden(err)})
	if jerr != nil {
		return
	}
	if err := s.st.SetSetting(ctx, settingRoleError, string(b)); err != nil {
		s.log.Warn("discord: role error not saved", "err", err)
	}
}

// clearRoleError forgets the refusal shown, only one of source unless "".
func (s *service) clearRoleError(ctx context.Context, source string) {
	if s.setting(ctx, settingRoleError) == "" {
		return
	}
	if cur := s.lastRoleError(ctx); source != "" && cur != nil && cur.Source != source {
		return
	}
	if err := s.st.SetSetting(ctx, settingRoleError, ""); err != nil {
		s.log.Warn("discord: role error not cleared", "err", err)
	}
}

func (s *service) lastRoleError(ctx context.Context) *roleError {
	v := s.setting(ctx, settingRoleError)
	if v == "" {
		return nil
	}
	var r roleError
	if json.Unmarshal([]byte(v), &r) != nil {
		return nil
	}
	return &r
}

func (s *service) wait(ctx context.Context) {
	if pace <= 0 {
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(pace):
	}
}

// ---------------------------------------------------------------- resync

// syncResult is the outcome of the last resync (admin page).
type syncResult struct {
	At      time.Time `json:"at"`
	Members int       `json:"members"` // linked accounts looked at
	Changed int       `json:"changed"` // members whose roles changed
	Skipped int       `json:"skipped"` // not in the guild (left), skipped quietly
	Failed  int       `json:"failed"`
	Error   string    `json:"error,omitempty"` // the first failure, redacted
	// Forbidden: a failure was a 403 (the bot's role is below the role, or
	// it lacks "Manage Roles").
	Forbidden bool `json:"forbidden,omitempty"`
}

func (s *service) lastSync(ctx context.Context) *syncResult {
	v := s.setting(ctx, settingLastSync)
	if v == "" {
		return nil
	}
	var r syncResult
	if json.Unmarshal([]byte(v), &r) != nil {
		return nil
	}
	return &r
}

func (s *service) syncDue(ctx context.Context) bool {
	if !s.available(ctx) {
		return false
	}
	last := s.lastSync(ctx)
	return last == nil || s.now().Sub(last.At) >= syncEvery
}

// resync makes the roles of every linked member match the rules. One runs
// at a time; a member who left the guild is skipped quietly.
func (s *service) resync(ctx context.Context) *syncResult {
	if !s.cfg.ok() || !s.syncing.CompareAndSwap(false, true) {
		return nil
	}
	defer s.syncing.Store(false)
	s.processUnlinks(ctx, "")
	res := &syncResult{At: s.now().UTC()}
	retired, err := s.retiredRoles(ctx)
	if err != nil {
		s.log.Warn("discord: resync failed", "err", err)
		return nil
	}
	rc := s.roles(ctx)
	if err := s.refreshExcluded(ctx); err != nil {
		s.log.Warn("discord: ranking not refreshed", "err", err)
	}
	members, err := s.members(ctx)
	if err != nil {
		s.log.Warn("discord: resync failed", "err", err)
		return nil
	}
	enabled := s.enabled(ctx)
	if !enabled {
		members = nil // switched off: nothing is granted (queued removals above still ran)
	}
	for _, m := range members {
		if ctx.Err() != nil {
			return nil
		}
		res.Members++
		changed, err := s.syncMember(ctx, rc, retired, m)
		if changed {
			res.Changed++
		}
		switch {
		case err == nil:
		case gone(err):
			res.Skipped++
		default:
			res.Failed++
			if res.Error == "" {
				res.Error = s.cl.redact(err.Error())
			}
			res.Forbidden = res.Forbidden || forbidden(err)
		}
		if backingOff(err) {
			// The client refuses every call until Retry-After has passed:
			// going on would only count the rest as failed and hold the
			// worker for a pace per member. The next resync (or the role
			// check within five minutes) picks them up.
			break
		}
	}
	// A retired role is forgotten only once it was taken back from every
	// linked member and no queued removal still needs it. The same clean run
	// ends an earlier refusal shown on the admin page.
	if res.Failed == 0 && enabled && ctx.Err() == nil {
		var queued int
		_ = s.st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM discord_unlinks`).Scan(&queued)
		// Not a refusal of the role check: a resync never reads the member
		// list, so it cannot tell that the list is readable again (a
		// missing Server Members Intent would vanish from the admin page).
		if cur := s.lastRoleError(ctx); queued == 0 && s.staffWaiting() == 0 && (cur == nil || cur.Source != sourceAudit) {
			s.clearRoleError(ctx, "")
		}
		if queued == 0 && len(retired) > 0 {
			if err := s.st.Write(ctx, func(tx *store.Tx) error {
				for _, r := range retired {
					if _, err := tx.ExecContext(ctx, `DELETE FROM discord_retired_roles WHERE role_id = ?`, r); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				s.log.Warn("discord: retired roles not cleared", "err", err)
			}
		}
	}
	if b, err := json.Marshal(res); err == nil {
		if err := s.st.SetSetting(ctx, settingLastSync, string(b)); err != nil {
			s.log.Warn("discord: sync result not saved", "err", err)
		}
	}
	if res.Failed > 0 {
		s.log.Warn("discord: resync finished with failures", "failed", res.Failed, "reason", res.Error)
	}
	return res
}

func (s *service) members(ctx context.Context) ([]*member, error) {
	rows, err := s.st.Reader().QueryContext(ctx, memberSQL+` ORDER BY l.user_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*member
	for rows.Next() {
		m, err := scanMember(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- unlinks

// processUnlinks takes the roles back from Discord accounts whose link
// ended (only discordID when not "", then whether due or not). A row stays
// until Discord confirmed or unlinkAfter passed; a refused row is tried again
// after an exponential back-off (next_attempt_at), so it never blocks the
// rows behind it. A 403 (the bot lacks the permission) or a 429 stops the
// batch: the next rows would fail the same way. One warning per batch.
func (s *service) processUnlinks(ctx context.Context, discordID string) {
	if !s.cfg.ok() {
		return
	}
	now := s.now()
	q := `SELECT discord_user_id, queued_at, attempts FROM discord_unlinks`
	args := []any{}
	if discordID != "" {
		q += ` WHERE discord_user_id = ?`
		args = append(args, discordID)
	} else {
		q += ` WHERE next_attempt_at <= ?`
		args = append(args, now.UnixMilli())
	}
	rows, err := s.st.Reader().QueryContext(ctx, q+` ORDER BY next_attempt_at, queued_at LIMIT 200`, args...)
	if err != nil {
		s.log.Warn("discord: unlink queue unreadable", "err", err)
		return
	}
	type item struct {
		id       string
		queued   int64
		attempts int
	}
	var items []item
	for rows.Next() {
		var it item
		if rows.Scan(&it.id, &it.queued, &it.attempts) == nil {
			items = append(items, it)
		}
	}
	rows.Close()
	if len(items) == 0 {
		return
	}
	rc := s.roles(ctx)
	roles, err := s.retiredRoles(ctx)
	if err != nil {
		s.log.Warn("discord: unlink queue unreadable", "err", err)
		return
	}
	roles = append(roles, rc.ids()...)
	var (
		failures  int
		firstFail error
	)
	for _, it := range items {
		if ctx.Err() != nil {
			break
		}
		done, err := s.linked(ctx, it.id)
		if err != nil {
			// Unknown whether it is linked again: no role is taken, the
			// row stays as it is for the next run.
			s.log.Warn("discord: unlink queue: link unreadable", "err", err)
			failures++
			if firstFail == nil {
				firstFail = err
			}
			continue
		}
		var failed error
		if !done {
			failed = s.takeBack(ctx, it.id, roles)
			// Linked again while the roles were being taken back: give
			// them back (the resync does it if this fails or the link is
			// unreadable).
			again, lerr := s.linked(ctx, it.id)
			switch {
			case lerr != nil:
				s.log.Warn("discord: unlink queue: link unreadable", "err", lerr)
				s.requestSync()
				if failed == nil {
					failed = lerr
				}
				done = false
			case again:
				s.regrant(ctx, it.id)
				done, failed = true, nil
			default:
				done = failed == nil || s.now().Sub(time.UnixMilli(it.queued)) > unlinkAfter
			}
		}
		id := it.id
		if done {
			if err := s.st.Write(ctx, func(tx *store.Tx) error {
				_, err := tx.ExecContext(ctx, `DELETE FROM discord_unlinks WHERE discord_user_id = ?`, id)
				return err
			}); err != nil {
				s.log.Warn("discord: unlink queue not updated", "err", err)
			}
			continue
		}
		failures++
		if firstFail == nil {
			firstFail = failed
		}
		next := s.now().Add(unlinkBackoff(it.attempts + 1)).UnixMilli()
		if err := s.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE discord_unlinks SET attempts = attempts + 1, next_attempt_at = ?
				WHERE discord_user_id = ?`, next, id)
			return err
		}); err != nil {
			s.log.Warn("discord: unlink queue not updated", "err", err)
		}
		if forbidden(failed) || backingOff(failed) {
			break
		}
	}
	if failures > 0 {
		s.log.Warn("discord: roles not taken back yet", "failed", failures, "reason", s.cl.redact(firstFail.Error()))
		if forbidden(firstFail) {
			s.noteRoleError(ctx, sourceUnlink, firstFail)
		}
	}
}

// takeBack removes the given roles from a Discord account, only those it
// holds (one read, then a call per role held). A member who left the guild
// has none left.
func (s *service) takeBack(ctx context.Context, discordID string, roles []string) error {
	have, err := s.cl.memberRoles(ctx, discordID)
	s.wait(ctx)
	if err != nil {
		if gone(err) {
			return nil
		}
		return err
	}
	_, err = s.applyRoles(ctx, discordID, nil, roles, have)
	return err
}

// unlinkBackoff is the wait before attempt n+1 of a refused removal.
func unlinkBackoff(attempts int) time.Duration {
	d := unlinkRetry
	for i := 1; i < attempts && d < unlinkMaxWait; i++ {
		d *= 2
	}
	return min(d, unlinkMaxWait)
}

// forbidden: Discord refused for want of a permission (the bot's role is
// below the role, or "Manage Roles" is missing).
func forbidden(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.status == http.StatusForbidden
}

// linked reports whether a Discord account is linked (again). A read error
// is returned, never taken for "not linked": the callers would take the
// roles of a linked member.
func (s *service) linked(ctx context.Context, discordID string) (bool, error) {
	if err := s.linkedErr.Load(); err != nil {
		return false, *err
	}
	var n int
	if err := s.st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM discord_links WHERE discord_user_id = ?`, discordID).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// regrant gives a relinked member the roles the rules give them, or leaves
// it to a resync.
func (s *service) regrant(ctx context.Context, discordID string) {
	m, err := scanMember(s.st.Reader().QueryRowContext(ctx, memberSQL+` WHERE l.discord_user_id = ?`, discordID))
	if err != nil {
		s.requestSync()
		return
	}
	if !s.enabled(ctx) {
		return
	}
	add, _ := s.roles(ctx).want(m)
	if _, err := s.applyRoles(ctx, discordID, add, nil, nil); err != nil {
		s.requestSync()
	}
}

// memberRoles reads the role ids a guild member holds.
func (c *client) memberRoles(ctx context.Context, userID string) ([]string, error) {
	var m struct {
		Roles []string `json:"roles"`
	}
	if err := c.json(ctx, http.MethodGet, "/guilds/"+c.cfg.guildID+"/members/"+userID, nil, &m); err != nil {
		return nil, err
	}
	if m.Roles == nil {
		m.Roles = []string{}
	}
	return m.Roles, nil
}
