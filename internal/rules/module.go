// Package rules is the per-recipient rules stage that runs when a message is
// delivered to a local user: user filters, whole-mailbox forwarding and
// vacation auto-replies. Owner: the "inbound" feature agent.
//
// It implements delivery.Rules and installs itself in Init with
// a.Delivery.SetRules(...). For every (message, local user) pair
// delivery.Service.Deliver calls Plan, which reads the user's settings
//
//	a.Store.ListFilters(ctx, userID)    []*store.Filter (conditions/actions: see store.Filter*)
//	a.Store.GetForwarding(ctx, userID)  *store.Forwarding (use ActiveTargets)
//	a.Store.GetVacation(ctx, userID)    *store.Vacation   (use ActiveAt)
//
// and answers with a delivery.Plan: where to file (Mailbox / SpecialUse),
// Flags, Keywords, Discard, and an After callback that runs inside the
// delivery transaction to queue forwards and auto-replies with
// a.Outbound.SubmitTx (submit.KindForward / submit.KindSystem) and to record
// state such as "already replied to this sender".
//
// Things this package must get right: never auto-reply to the null sender,
// to mailing lists / bulk mail (Precedence, List-Id, Auto-Submitted) or to
// its own replies; never forward a message that already passed through this
// user's forward (loop headers); keep forwards and replies out of the user's
// send limits (the Kind takes care of that).
//
// Tables (e.g. vacation reply log) are prefixed "rules_" and registered
// through Module.Migrations. The settings tables themselves are core tables
// written by internal/accounts; do not write them from here.
//
// Forwarding (user forwarding and filter "forward" actions, verified
// targets only) rewrites the envelope sender with SRS (package srs) in the
// recipient's domain, and installs a delivery.AddressHook that routes
// bounces to SRS0=/SRS1= addresses back to the original sender. The SRS
// secret is UPLANCEMAIL_RULES_SRS_SECRET, else the instance setting
// "rules.srs_secret" (generated on first use).
//
// Junk (as classified by the inbound checks) is never forwarded nor
// auto-replied to, and filters cannot move it out of Junk. Forwards and
// auto-replies carry the inbound verdict (OriginAuth) and are billed to the
// user (BillTo). Auto-replies go only to authenticated senders whose
// envelope domain aligns with the header From, at most 50 per user per day.
// Mail to a hide-my-email alias (internal/aliases) gets no auto-reply.
//
// SRS bounce addresses accept only bounces (MAIL FROM:<>) as the single
// recipient of a transaction, rate-limited per address and per client IP
// (srsGuard, an inbound RcptChecker).
package rules

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"uplancemail/internal/aliases"
	"uplancemail/internal/app"
	"uplancemail/internal/auth"
	"uplancemail/internal/delivery"
	"uplancemail/internal/rules/srs"
	"uplancemail/internal/smtpin"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

const (
	envSRSSecret     = "UPLANCEMAIL_RULES_SRS_SECRET"
	settingSRSSecret = "rules.srs_secret"
)

// instances maps a running app to its engine (for tests).
var instances sync.Map

func init() {
	var e *engine
	app.Register(app.Module{
		Name:       "rules",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			e = &engine{
				st:        a.Store,
				auth:      a.Auth,
				out:       a.Outbound,
				log:       a.Log.With("module", "rules"),
				hostname:  strings.ToLower(a.Cfg.Hostname),
				envSecret: strings.TrimSpace(a.Cfg.Getenv(envSRSSecret)),
				done:      make(chan struct{}),
			}
			instances.Store(a, e)
			a.Delivery.SetRules(e)
			a.Delivery.SetAddressHook(e.resolveSRS)
			a.Inbound.Add(smtpin.OrderSPF+40, &srsGuard{e: e})
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			a.Go("rules-maintenance", func() error { e.maintain(); return nil })
			return nil
		},
		Stop: func(ctx context.Context) error {
			e.stopOnce.Do(func() { close(e.done) })
			return nil
		},
	})
}

type engine struct {
	st        *store.Store
	auth      *auth.Service // in-memory limits per client (srsguard.go)
	out       *submit.Switch
	log       *slog.Logger
	hostname  string
	envSecret string
	skew      atomic.Int64 // added to the clock (tests)

	srsMu sync.Mutex
	srs   *srs.SRS

	stopOnce sync.Once
	done     chan struct{}
}

// codec returns the SRS codec, loading or creating the secret on first use.
// It may write the store, so it must never be called inside a transaction.
func (e *engine) codec(ctx context.Context) (*srs.SRS, error) {
	e.srsMu.Lock()
	defer e.srsMu.Unlock()
	if e.srs != nil {
		return e.srs, nil
	}
	secret := e.envSecret
	if secret == "" {
		v, ok, err := e.st.GetSetting(ctx, settingSRSSecret)
		if err != nil {
			return nil, err
		}
		if !ok || v == "" {
			b := make([]byte, 32)
			rand.Read(b)
			v = hex.EncodeToString(b)
			if err := e.st.SetSetting(ctx, settingSRSSecret, v); err != nil {
				return nil, err
			}
		}
		secret = v
	}
	e.srs = srs.New([]byte(secret))
	e.srs.Now = e.now
	return e.srs, nil
}

// resolveSRS is the delivery.AddressHook: a valid SRS address on one of our
// verified domains routes to the original sender (bounces of forwards).
func (e *engine) resolveSRS(ctx context.Context, rcpt string) (*delivery.Route, bool, error) {
	local, domain, err := store.SplitAddress(rcpt)
	if err != nil || !srs.IsSRS(local) {
		return nil, false, nil
	}
	d, err := e.st.DomainByName(ctx, domain)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !d.Verified()) {
		return nil, false, nil
	} else if err != nil {
		return nil, false, err
	}
	c, err := e.codec(ctx)
	if err != nil {
		return nil, false, err
	}
	orig, err := c.Reverse(rcpt)
	if err != nil {
		e.log.Info("SRS address refused", "rcpt", rcpt, "err", err)
		return nil, false, nil
	}
	if _, _, err := store.SplitAddress(orig); err != nil {
		return nil, false, nil
	}
	return &delivery.Route{Rcpt: local + "@" + domain, External: []string{orig}}, true, nil
}

// maintain expires old rows of the module's tables once an hour.
func (e *engine) maintain() {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		now := e.now()
		err := e.st.Write(ctx, func(tx *store.Tx) error {
			if _, err := tx.ExecContext(ctx, `DELETE FROM rules_vacation_log WHERE replied_at < ?`, now.AddDate(-1, 0, 0).UnixMilli()); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `DELETE FROM rules_forward_log WHERE forwarded_at < ?`, now.Add(-forwardLoopWindow).UnixMilli())
			return err
		})
		cancel()
		if err != nil {
			e.log.Warn("rules maintenance", "err", err)
		}
		select {
		case <-e.done:
			return
		case <-t.C:
		}
	}
}

// Plan implements delivery.Rules.
func (e *engine) Plan(ctx context.Context, in delivery.RuleInput) (*delivery.Plan, error) {
	u := in.User
	filters, err := e.st.ListFilters(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("rules: filters: %w", err)
	}
	fwd, err := e.st.GetForwarding(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("rules: forwarding: %w", err)
	}
	vac, err := e.st.GetVacation(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("rules: vacation: %w", err)
	}
	msg := newMessageView(in.Message)
	plan := &delivery.Plan{}

	// ---- filters
	verified := map[string]bool{}
	for _, t := range fwd.Targets {
		if !t.VerifiedAt.IsZero() {
			verified[strings.ToLower(t.Address)] = true
		}
	}
	var forwardTo []string
	addForward := func(addr string) {
		addr = strings.ToLower(strings.TrimSpace(addr))
		if addr == strings.ToLower(u.Email) || addr == strings.ToLower(in.Rcpt) {
			return
		}
		for _, x := range forwardTo {
			if x == addr {
				return
			}
		}
		forwardTo = append(forwardTo, addr)
	}
	filed, discardedByFilter := false, false
	for _, f := range filters {
		if !f.Enabled || !matchFilter(f, msg) {
			continue
		}
		for _, a := range f.Actions {
			switch a.Type {
			case store.FilterActionMove:
				if !filed && !in.Junk {
					if name, err := store.CanonicalMailboxName(a.Value); err == nil {
						plan.Mailbox, filed = name, true
					}
				}
			case store.FilterActionJunk:
				plan.Mailbox, plan.SpecialUse, filed = "", store.SpecialJunk, true
			case store.FilterActionMarkRead:
				plan.Flags |= store.FlagSeen
			case store.FilterActionFlag:
				plan.Flags |= store.FlagFlagged
			case store.FilterActionKeyword:
				if kw, err := store.NormalizeKeywords([]string{a.Value}); err == nil {
					plan.Keywords = append(plan.Keywords, kw...)
				}
			case store.FilterActionForward:
				if verified[strings.ToLower(strings.TrimSpace(a.Value))] {
					addForward(a.Value)
				} else {
					e.log.Info("filter forward to unverified target ignored", "user", u.ID, "filter", f.ID)
				}
			case store.FilterActionDiscard:
				plan.Discard, discardedByFilter = true, true
			}
		}
		if f.Stop {
			break
		}
	}
	junk := in.Junk || plan.SpecialUse == store.SpecialJunk

	// ---- whole-mailbox forwarding
	targets := fwd.ActiveTargets()
	for _, t := range targets {
		addForward(t)
	}
	if junk {
		forwardTo = nil // never forward spam: it would burn our IP's reputation
	}
	if len(forwardTo) > 0 && store.UTF8LocalPart(in.MailFrom) {
		// A forward keeps the sender in its SRS form, which for an
		// internationalized sender (RFC 6531) has a UTF-8 local part at our
		// domain: smtpin refuses those, so a bounce could not come back.
		// The copy stays here, even under a forward-only rule, instead of
		// the delivery failing.
		e.log.Info("forward skipped: internationalized sender", "user", u.ID)
		forwardTo = nil
	}
	var mailFrom string
	if len(forwardTo) > 0 {
		loop, err := e.isLoop(ctx, u.ID, in.Message, msg)
		if err != nil {
			return nil, err
		}
		if loop {
			e.log.Warn("forwarding loop detected, not forwarding", "user", u.ID, "msgid", in.Message.Meta.MessageID)
			forwardTo = nil
		}
	}
	if len(forwardTo) > 0 {
		_, rcptDomain, err := store.SplitAddress(in.Rcpt)
		if err != nil {
			_, rcptDomain, _ = store.SplitAddress(u.Email)
		}
		c, err := e.codec(ctx)
		if err != nil {
			return nil, fmt.Errorf("rules: srs: %w", err)
		}
		if mailFrom, err = c.Forward(in.MailFrom, rcptDomain); err != nil {
			mailFrom = "" // malformed sender: forward with the null sender
		}
		// Forward-only: drop the local copy, but only while outbound can take
		// it (otherwise keep it rather than lose it).
		if len(targets) > 0 && !fwd.KeepCopy && e.out.Available() {
			plan.Discard = true
		}
	}

	// ---- vacation
	replyTo := ""
	if !discardedByFilter && !junk && vac.ActiveAt(e.now()) && vacationEligible(in, msg) {
		// Never for a hide-my-email alias: the same text (and the account's
		// name) from several aliases would tie them together, and a reply
		// tells the sender the alias is read. Every recipient of this copy
		// counts: with an alias and the account address in one envelope, a
		// reply (or its absence) would tie the two together.
		hidden, err := anyAlias(ctx, e.st, in)
		if err != nil {
			e.log.Warn("vacation: alias check failed, no reply", "user", u.ID, "err", err)
		}
		if err == nil && !hidden {
			replyTo = strings.ToLower(in.MailFrom)
		}
	}

	if len(forwardTo) == 0 && replyTo == "" {
		if !plan.Discard && plan.Mailbox == "" && plan.SpecialUse == "" && plan.Flags == 0 && len(plan.Keywords) == 0 {
			return nil, nil
		}
		return plan, nil
	}
	plan.After = func(ctx context.Context, tx *store.Tx, m *store.Message) error {
		if len(forwardTo) > 0 {
			_, err := e.out.SubmitTx(ctx, tx, submit.Submission{Kind: submit.KindForward, UserID: u.ID, MailFrom: mailFrom,
				Rcpts: forwardTo, Message: in.Message, ForwardedFor: in.Rcpt, Source: "rules",
				OriginAuth: in.Auth, BillTo: u.ID})
			switch {
			case err != nil && m == nil:
				// Nothing filed locally: failing here defers the message
				// (the sender retries) instead of losing it.
				return fmt.Errorf("rules: forward: %w", err)
			case err != nil:
				e.log.Warn("forward failed, local copy kept", "user", u.ID, "err", err)
			default:
				if _, err := tx.ExecContext(ctx, `INSERT INTO rules_forward_log (user_id, hash, forwarded_at) VALUES (?, ?, ?)
					ON CONFLICT (user_id, hash) DO UPDATE SET forwarded_at = excluded.forwarded_at`, u.ID, in.Message.Hash, tx.Now()); err != nil {
					return err
				}
			}
		}
		if replyTo != "" {
			if err := e.sendVacation(ctx, tx, in, vac, replyTo); err != nil {
				return err
			}
		}
		return nil
	}
	return plan, nil
}

// anyAlias reports whether any envelope recipient of this copy is or was a
// hide-my-email alias, +tag included.
func anyAlias(ctx context.Context, st *store.Store, in delivery.RuleInput) (bool, error) {
	for _, r := range append([]string{in.Rcpt}, in.Rcpts...) {
		if ok, err := aliases.Issued(ctx, st, r); err != nil || ok {
			return ok, err
		}
	}
	return false, nil
}

// forwardLoopWindow is how long a forwarded message is remembered.
const forwardLoopWindow = 7 * 24 * time.Hour

// maxOwnHops: a message that already passed this server this many times is
// circling between forwarders.
const maxOwnHops = 3

func (e *engine) isLoop(ctx context.Context, userID int64, p *store.Prepared, msg *messageView) (bool, error) {
	var at int64
	err := e.st.Reader().QueryRowContext(ctx, `SELECT forwarded_at FROM rules_forward_log WHERE user_id = ? AND hash = ?`, userID, p.Hash).Scan(&at)
	if err == nil && at > e.now().Add(-forwardLoopWindow).UnixMilli() {
		return true, nil
	}
	if err != nil && !isNoRows(err) {
		return false, err
	}
	n := 0
	for _, r := range msg.header().Values("Received") {
		if e.hostname != "" && strings.Contains(strings.ToLower(r), "by "+e.hostname) {
			n++
		}
	}
	return n >= maxOwnHops, nil
}

func (e *engine) now() time.Time { return time.Now().Add(time.Duration(e.skew.Load())) }
