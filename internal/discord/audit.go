package discord

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"
)

// The role check: every auditEvery the worker reads the guild's member list
// (one call per memberPage members) and corrects what drifted on Discord's
// side, where the rest of this feature only ever looks at linked members
// after a change here:
//
//   - a linked member gets exactly the managed roles the rules give them
//     (a role given or taken by hand on Discord is put right);
//   - a member who is not linked loses every managed role (the configured
//     ones and the retired ones): only a link earns them. The guild's owner
//     and bots are never touched.
//
// Managed roles only: a role this feature does not configure is never read
// as a reason to act nor changed. Needs the bot's "Server Members Intent"
// (Developer Portal → Bot → Privileged Gateway Intents); without it Discord
// answers 403 and the admin page says so. Runs only while linking is on.
//
// Race with a link being made: the link is stored before its roles are
// given (callback), and the links are read after the member list, so roles
// seen in the list either belong to a link read here or were there before
// it. Right before taking roles from a member who is not linked, the link
// is looked up again; linked meanwhile, the rules give theirs back.
const (
	auditEvery = 5 * time.Minute
	memberPage = 1000
	maxPages   = 200 // 200 000 members; more are not looked at
)

const settingLastAudit = "discord.last_audit" // JSON auditResult

// sourceAudit: a refusal of the role check (roleError.Source).
const sourceAudit = "audit"

// codeMissingAccess is Discord's answer to a member list without the intent.
const codeMissingAccess = 50001

// auditResult is the outcome of the last role check (admin page). No ids.
type auditResult struct {
	At      time.Time `json:"at"`
	Members int       `json:"members"` // guild members read
	Fixed   int       `json:"fixed"`   // members whose roles were corrected
	Failed  int       `json:"failed"`
	// Intent: the member list was refused (403, code 50001): the bot lacks
	// the Server Members Intent.
	Intent bool `json:"intent,omitempty"`
}

func (s *service) lastAudit(ctx context.Context) *auditResult {
	v := s.setting(ctx, settingLastAudit)
	if v == "" {
		return nil
	}
	var r auditResult
	if json.Unmarshal([]byte(v), &r) != nil {
		return nil
	}
	return &r
}

// auditDue: linking is on and the last check is auditEvery ago.
func (s *service) auditDue(ctx context.Context) bool {
	if !s.available(ctx) {
		return false
	}
	last := s.lastAudit(ctx)
	return last == nil || s.now().Sub(last.At) >= auditEvery
}

// missingIntent: the member list was refused for want of the intent.
func missingIntent(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.status == http.StatusForbidden && ae.code == codeMissingAccess
}

// checkRoles runs the role check once. nil: not run (switched off, a 429, the
// database unreadable).
func (s *service) checkRoles(ctx context.Context) *auditResult {
	if !s.available(ctx) {
		return nil
	}
	rc := s.roles(ctx)
	retired, err := s.retiredRoles(ctx)
	if err != nil {
		s.log.Warn("discord: role check failed", "err", err)
		return nil
	}
	managed := append(rc.ids(), retired...)
	res := &auditResult{At: s.now().UTC()}
	save := func() *auditResult {
		if b, err := json.Marshal(res); err == nil {
			if err := s.st.SetSetting(ctx, settingLastAudit, string(b)); err != nil {
				s.log.Warn("discord: role check result not saved", "err", err)
			}
		}
		return res
	}
	if len(managed) == 0 {
		return save()
	}
	fail := func(err error) *auditResult {
		res.Failed++
		res.Intent = missingIntent(err)
		s.log.Warn("discord: role check failed", "reason", s.cl.redact(err.Error()))
		s.noteRoleError(ctx, sourceAudit, err)
		return save()
	}

	owner, err := s.cl.guildOwner(ctx)
	s.wait(ctx)
	if err != nil {
		if backingOff(err) {
			return nil
		}
		return fail(err)
	}
	// Every member, by id; bots and the owner are left out at once.
	held := map[string][]string{}
	after := ""
	for range maxPages {
		page, err := s.cl.listMembers(ctx, after, memberPage)
		s.wait(ctx)
		if err != nil {
			if backingOff(err) {
				return nil
			}
			return fail(err)
		}
		for _, m := range page {
			res.Members++
			if snowflake(m.User.ID) && !m.User.Bot && m.User.ID != owner {
				held[m.User.ID] = m.Roles
			}
		}
		if len(page) < memberPage {
			break
		}
		// The next page starts after the last id; one that is missing or
		// not past the previous one would read the same page again, up to
		// maxPages times.
		next := page[len(page)-1].User.ID
		if !snowflake(next) || (after != "" && !idAfter(next, after)) {
			return fail(&apiError{status: http.StatusOK, reason: "unreadable member list"})
		}
		after = next
	}

	// The links, read after the list (see the race note above).
	members, err := s.members(ctx)
	if err != nil {
		s.log.Warn("discord: role check failed", "err", err)
		return nil
	}
	linked := map[string]bool{}
	var firstFail error
	note := func(err error) bool {
		if err == nil || gone(err) {
			return true
		}
		res.Failed++
		if firstFail == nil {
			firstFail = err
		}
		return !forbidden(err) && !backingOff(err) // these would fail the same way for the rest
	}
	for _, m := range members {
		linked[m.discordID] = true
		have, in := held[m.discordID]
		if !in {
			continue // not on the server (left): nothing to correct
		}
		add, drop := rc.want(m)
		for _, r := range retired {
			if !rc.uses(r) {
				drop = append(drop, r)
			}
		}
		if !drifted(have, add, drop) {
			continue
		}
		if ctx.Err() != nil {
			return nil
		}
		changed, err := s.syncMember(ctx, rc, retired, m)
		if changed {
			res.Fixed++
		}
		if !note(err) {
			break
		}
	}
	if firstFail == nil {
		for id, have := range held {
			if linked[id] || !slices.ContainsFunc(have, func(r string) bool { return slices.Contains(managed, r) }) {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			now, err := s.linked(ctx, id)
			if err != nil {
				// Unknown whether linked meanwhile: no role is taken.
				s.log.Warn("discord: role check: link unreadable", "err", err)
				if !note(err) {
					break
				}
				continue
			}
			if now {
				continue // linked meanwhile: its roles are its link's
			}
			err = s.takeBack(ctx, id, managed)
			again, lerr := s.linked(ctx, id)
			if lerr != nil {
				// The roles may belong to a link made meanwhile: the
				// resync gives them back if so.
				s.log.Warn("discord: role check: link unreadable", "err", lerr)
				s.requestSync()
				if err == nil {
					err = lerr
				}
			} else if again {
				s.regrant(ctx, id) // linked while the roles were being taken back
				continue
			}
			if err == nil {
				res.Fixed++
			}
			if !note(err) {
				break
			}
		}
	}
	if firstFail != nil {
		s.log.Warn("discord: role check could not correct every member", "failed", res.Failed, "reason", s.cl.redact(firstFail.Error()))
		s.noteRoleError(ctx, sourceAudit, firstFail)
	} else {
		s.clearRoleError(ctx, sourceAudit)
		if res.Fixed > 0 {
			s.log.Info("discord: role check corrected members", "fixed", res.Fixed)
		}
	}
	return save()
}

// idAfter reports whether snowflake a is greater than snowflake b.
func idAfter(a, b string) bool {
	x, _ := strconv.ParseUint(a, 10, 64)
	y, _ := strconv.ParseUint(b, 10, 64)
	return x > y
}

// drifted reports whether roles held differ from the rules: a role due is
// missing, or one not due is held.
func drifted(have, add, drop []string) bool {
	for _, r := range add {
		if !slices.Contains(have, r) {
			return true
		}
	}
	for _, r := range drop {
		if slices.Contains(have, r) {
			return true
		}
	}
	return false
}
