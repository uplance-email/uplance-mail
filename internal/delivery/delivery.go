// Package delivery turns "this message is for these addresses" into rows in
// users' mailboxes. It is the single way mail gets INTO local mailboxes from
// the transport side: inbound SMTP, the outbound queue (local recipients,
// bounces) and anything else that injects mail all call Service.Deliver.
//
// Per local recipient it runs the rules stage (user filters, forwarding,
// vacation — see Rules, implemented by internal/rules) and files the message;
// external alias targets go to the outbound Submitter. All of it commits in
// one store transaction, so a message is either accepted for everyone or for
// no one and a retry by the sender never duplicates it.
package delivery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

var (
	// ErrNotLocal: the address is not on a verified local domain (relay).
	ErrNotLocal = errors.New("delivery: domain is not local")
	// ErrNoSuchUser: local domain, but no address/alias/catch-all matches.
	ErrNoSuchUser = errors.New("delivery: no such user")
	// ErrNothingDelivered: no recipient could take the message for a reason
	// other than quota (e.g. forward-only address while outbound is down).
	ErrNothingDelivered = errors.New("delivery: message could not be delivered to any recipient")
	// ErrRateLimited is returned (wrapped) by an Intake that refuses a
	// message for now because its sender sends too much; SMTP defers it.
	ErrRateLimited = errors.New("delivery: sender over a rate limit, try again later")
)

// maxForwardDepth bounds alias -> alias chains (and breaks loops).
const maxForwardDepth = 5

// Route is where mail for one recipient address goes.
type Route struct {
	Rcpt     string   // the address as resolved (lowercase)
	Users    []int64  // local users receiving a copy
	External []string // non-local alias targets (handed to the outbound Submitter)
	Intake   bool     // claimed by the Intake (support tickets): taken by a module, never filed into a mailbox
	// Mailbox: Rcpt is a user's own mailbox address, not an alias or a
	// catch-all match.
	Mailbox bool
	// Kind is the kind of the address Rcpt matched (store.AddressMailbox,
	// AddressAlias, AddressCatchAll); "" for routes not resolved from an
	// address (UserRoute, role addresses). Of several recipients that reach
	// the same user, it decides which one the stored copy records (Deliver).
	Kind string
}

// UserRoute addresses a message directly to a user's mailbox, bypassing
// address resolution (system mail, bounces to a local sender).
func UserRoute(rcpt string, userID int64) *Route {
	return &Route{Rcpt: rcpt, Users: []int64{userID}}
}

// ---------------------------------------------------------------- rules seam

// Rules is the per-recipient rules stage: user filters, whole-mailbox
// forwarding and vacation auto-replies. It is implemented by internal/rules
// (reading store.ListFilters / GetForwarding / GetVacation) and installed
// with Service.SetRules from that module's Init.
type Rules interface {
	// Plan decides what happens to one message for one local user. It runs
	// before the delivery transaction and may read the message and the
	// user's settings, but must not write. A nil Plan means "deliver
	// normally". An error defers the whole message (the sender retries).
	Plan(ctx context.Context, in RuleInput) (*Plan, error)
}

// RuleInput describes one message for one local recipient.
type RuleInput struct {
	User *store.User
	Rcpt string // envelope recipient that led to this user (the one the copy records, see Deliver)
	// Rcpts are all envelope recipients of this message that reach this user
	// (Rcpt among them): the user gets one copy, so a rule that must not act
	// for some addresses (no vacation reply for a hide-my-email alias) checks
	// them all, whatever their order in the envelope.
	Rcpts    []string
	MailFrom string          // envelope sender; "" = null sender (never auto-reply)
	Message  *store.Prepared // Meta has the parsed headers; Open() the raw bytes
	Junk     bool            // the inbound checks classified the message as spam
	Source   string          // Envelope.Source
	Auth     SenderAuth      // Envelope.Auth: only reply to / forward for senders with Auth.Passed()
}

// SenderAuth is the inbound authentication verdict of the envelope sender.
type SenderAuth = submit.SenderAuth

// Plan is the outcome of the rules stage for one recipient.
type Plan struct {
	Discard    bool        // do not file the message for this user
	Mailbox    string      // file into this mailbox (created if missing); "" = see SpecialUse
	SpecialUse string      // file into the mailbox with this role (store.SpecialJunk, ...); "" = INBOX, or Junk for spam
	Flags      store.Flags // initial flags, e.g. store.FlagSeen for "mark as read"
	Keywords   []string    // initial keywords

	// After, if set, runs inside the delivery transaction once the message is
	// filed (m is nil when Discard is set). Queue forwards and auto-replies
	// here with Submitter.SubmitTx and record rule state (e.g. "already
	// replied to this sender") in the module's own tables, so they commit
	// atomically with the delivery. Must not block on the network. An error
	// aborts the whole delivery.
	After func(ctx context.Context, tx *store.Tx, m *store.Message) error
}

// ---------------------------------------------------------------- service

// Service is safe for concurrent use.
type Service struct {
	st  *store.Store
	out *submit.Switch
	log *slog.Logger

	mu      sync.RWMutex
	rules   Rules
	hook    AddressHook
	intake  Intake
	receipt ReceiptHook
	hidden  HiddenCheck
	fwdOK   ForwardCheck
}

// AddressHook can claim a recipient address before the normal lookup (rules:
// SRS bounce addresses resolve to the original sender). ok=false falls through.
type AddressHook func(ctx context.Context, rcpt string) (r *Route, ok bool, err error)

// SetAddressHook installs the address hook. Called once from Init; panics if
// called twice.
func (s *Service) SetAddressHook(h AddressHook) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h == nil || s.hook != nil {
		panic("delivery: SetAddressHook called with nil or twice")
	}
	s.hook = h
}

func (s *Service) getHook() AddressHook {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hook
}

// ---------------------------------------------------------------- receipt seam

// ReceiptHook is told, inside the delivery transaction, about every local
// recipient that was served (filed, or discarded by a rule). internal/aliases
// counts mail per alias with it. Counters only: it must not read the message
// and must not block. An error is logged and does not stop the delivery.
type ReceiptHook func(ctx context.Context, tx *store.Tx, d Delivered) error

// SetReceiptHook installs the receipt hook. Called once from Init; panics if
// called twice.
func (s *Service) SetReceiptHook(h ReceiptHook) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h == nil || s.receipt != nil {
		panic("delivery: SetReceiptHook called with nil or twice")
	}
	s.receipt = h
}

func (s *Service) getReceipt() ReceiptHook {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.receipt
}

// ---------------------------------------------------------------- hidden seam

// HiddenCheck reports whether rcpt (lower case, maybe with a +tag) is a
// hide-my-email alias. internal/aliases installs it.
type HiddenCheck func(ctx context.Context, rcpt string) (bool, error)

// SetHiddenCheck installs the hide-my-email check. Called once from Init;
// panics if called twice.
func (s *Service) SetHiddenCheck(h HiddenCheck) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h == nil || s.hidden != nil {
		panic("delivery: SetHiddenCheck called with nil or twice")
	}
	s.hidden = h
}

func (s *Service) getHidden() HiddenCheck {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hidden
}

// ---------------------------------------------------------------- forward seam

// ForwardCheck reports whether address a may still forward to the outside
// address target (lower case): whoever had to confirm the target when the
// forward was set must still have it confirmed. internal/domains installs it
// (its confirmation model). Without one, every forward is followed.
type ForwardCheck func(ctx context.Context, a *store.Address, target string) (bool, error)

// SetForwardCheck installs the forward check. Called once from Init; panics
// if called twice.
func (s *Service) SetForwardCheck(h ForwardCheck) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h == nil || s.fwdOK != nil {
		panic("delivery: SetForwardCheck called with nil or twice")
	}
	s.fwdOK = h
}

func (s *Service) getForwardCheck() ForwardCheck {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.fwdOK
}

// ---------------------------------------------------------------- intake seam

// Intake takes mail for addresses that are not mailboxes but a module's
// business data (internal/support: mail to the support addresses becomes
// tickets, stored readable for the team and never sealed). Claimed addresses
// resolve before the address hook and the normal lookup, so no account ever
// receives them. The message has passed every inbound check by then
// (smtpin); IntakeInput.Junk carries the spam verdict.
type Intake interface {
	// Claims reports whether the intake takes mail for rcpt (lower case).
	Claims(ctx context.Context, rcpt string) (bool, error)
	// Take runs once per message for all claimed recipients, before the
	// delivery transaction: it may read and parse the message but must not
	// write. write runs inside the transaction (no network, no slow I/O; an
	// error aborts the whole delivery), done after the commit. Either may be nil.
	Take(ctx context.Context, in IntakeInput) (write func(ctx context.Context, tx *store.Tx) error, done func(), err error)
}

// IntakeInput is one message for the Intake.
type IntakeInput struct {
	Rcpts    []string        // the claimed envelope recipients
	MailFrom string          // envelope sender; "" = null sender
	Message  *store.Prepared // Meta has the parsed headers; Open() the raw bytes
	Junk     bool            // the inbound checks classified the message as spam
	Source   string          // Envelope.Source
	Auth     SenderAuth      // Envelope.Auth
	RemoteIP netip.Addr      // Envelope.RemoteIP: in-memory rate limits only, never stored
}

// SetIntake installs the intake. Called once from Init; panics if called twice.
func (s *Service) SetIntake(i Intake) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i == nil || s.intake != nil {
		panic("delivery: SetIntake called with nil or twice")
	}
	s.intake = i
}

func (s *Service) getIntake() Intake {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.intake
}

// New creates the service. out is where external alias targets are sent.
func New(st *store.Store, out *submit.Switch, log *slog.Logger) *Service {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if out == nil {
		out = &submit.Switch{}
	}
	return &Service{st: st, out: out, log: log}
}

// SetRules installs the rules stage. Called once from the rules module's
// Init; panics if called twice.
func (s *Service) SetRules(r Rules) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r == nil || s.rules != nil {
		panic("delivery: SetRules called with nil or twice")
	}
	s.rules = r
}

func (s *Service) getRules() Rules {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rules
}

// CanForward reports whether external forward targets can be accepted right
// now (an outbound implementation is installed).
func (s *Service) CanForward() bool { return s.out.Available() }

// Resolve expands a recipient address through aliases, catch-alls and local
// forwards. It returns ErrNotLocal or ErrNoSuchUser for addresses we must
// not accept.
func (s *Service) Resolve(ctx context.Context, rcpt string) (*Route, error) {
	local, domain, err := store.SplitAddress(rcpt)
	if err != nil {
		return nil, ErrNotLocal
	}
	if in := s.getIntake(); in != nil {
		ok, err := in.Claims(ctx, local+"@"+domain)
		if err != nil {
			return nil, err
		}
		if ok {
			return &Route{Rcpt: local + "@" + domain, Intake: true}, nil
		}
	}
	if h := s.getHook(); h != nil {
		hr, ok, err := h(ctx, local+"@"+domain)
		if err != nil {
			return nil, err
		}
		if ok {
			return hr, nil
		}
	}
	r := &Route{Rcpt: local + "@" + domain}
	users := map[int64]bool{}
	ext := map[string]bool{}
	visited := map[string]bool{}

	fwdOK := s.getForwardCheck()
	// from is the address whose forward led to addr (nil for the recipient
	// itself and for role targets, which the operator sets).
	var walk func(addr string, depth int, top bool, from *store.Address) error
	walk = func(addr string, depth int, top bool, from *store.Address) error {
		if visited[addr] {
			return nil
		}
		visited[addr] = true
		a, isLocal, err := s.st.LookupAddress(ctx, addr)
		if errors.Is(err, store.ErrNotFound) {
			switch {
			case top && !isLocal:
				return ErrNotLocal
			case top && store.IsRoleLocalPart(local):
				// postmaster@ and abuse@ of every hosted domain arrive
				// without an address of their own (store.RoleTargets).
				ids, fwd, err := s.st.RoleTargets(ctx, domain)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					return err
				}
				for _, id := range ids {
					if !users[id] {
						users[id] = true
						r.Users = append(r.Users, id)
					}
				}
				for _, t := range fwd {
					if err := walk(t, depth+1, false, nil); err != nil {
						return err
					}
				}
				return nil // nothing configured: ErrNoSuchUser below
			case top:
				return ErrNoSuchUser
			case !isLocal:
				if ext[addr] {
					return nil
				}
				if from != nil && fwdOK != nil {
					// The target's confirmation is checked again on every
					// message: a forward whose target was removed or never
					// confirmed is skipped (no addresses in the log).
					ok, err := fwdOK(ctx, from, addr)
					if err != nil {
						return err
					}
					if !ok {
						s.log.Warn("external forward skipped: target not confirmed", "address_id", from.ID)
						delete(visited, addr) // another address may still forward to it
						return nil
					}
				}
				ext[addr] = true
				r.External = append(r.External, addr)
			default:
				s.log.Warn("forward target does not exist", "rcpt", r.Rcpt, "target", addr)
			}
			return nil
		} else if err != nil {
			return err
		}
		if top {
			if a.Kind == store.AddressCatchAll {
				// A disabled or deleted hide-my-email alias is refused like an
				// unknown address, but its mail never goes to the domain's
				// catch-all: that would hand mail meant for the alias's owner
				// to whoever runs the catch-all (docs/ARCHITECTURE.md 5b).
				if h := s.getHidden(); h != nil {
					hidden, err := h(ctx, r.Rcpt)
					if err != nil {
						return err
					}
					if hidden {
						return ErrNoSuchUser
					}
				}
			}
			r.Kind = a.Kind
			r.Mailbox = a.Kind == store.AddressMailbox
		}
		if a.UserID != 0 && !users[a.UserID] {
			users[a.UserID] = true
			r.Users = append(r.Users, a.UserID)
		}
		for _, t := range a.Forwards {
			if depth >= maxForwardDepth {
				s.log.Warn("forward chain too deep", "rcpt", r.Rcpt, "at", addr)
				break
			}
			if err := walk(t, depth+1, false, a); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(r.Rcpt, 0, true, nil); err != nil {
		return nil, err
	}
	if len(r.Users) == 0 && len(r.External) == 0 {
		return nil, ErrNoSuchUser // e.g. an alias whose only targets vanished
	}
	return r, nil
}

// HasRoom reports whether a user can take size more bytes (advisory check
// for RCPT time; the authoritative check happens in the store on append).
func (s *Service) HasRoom(ctx context.Context, userID, size int64) (bool, error) {
	u, err := s.st.UserByID(ctx, userID)
	if err != nil {
		return false, err
	}
	return u.QuotaBytes == 0 || u.UsedBytes+size <= u.QuotaBytes, nil
}

// Envelope is one message transaction to deliver.
type Envelope struct {
	MailFrom    string     // envelope sender; "" = null sender
	Routes      []*Route   // resolved recipients (Resolve or UserRoute)
	Junk        bool       // spam verdict: file into Junk unless a rule decides otherwise
	IgnoreQuota bool       // system mail that must arrive (bounces)
	SkipRules   bool       // bypass the rules stage (imports, mail generated by rules themselves)
	Source      string     // "smtp" (inbound MX), "submission" (local user to local user), "system"
	Auth        SenderAuth // set by smtpin from the inbound checks; zero for local/system mail
	RemoteIP    netip.Addr // the SMTP client (smtpin); zero for local/system mail. Never stored
}

// Delivered is one local recipient that was served.
type Delivered struct {
	UserID  int64
	Rcpt    string
	Message *store.Message // nil if a rule discarded the message for this user
}

// Result reports what happened to an accepted message.
type Result struct {
	Delivered   []Delivered
	OverQuota   []Delivered // skipped: mailbox full (Message is nil). TODO(outbound): bounce these.
	Forwarded   []string    // external addresses queued with the Submitter
	Taken       []string    // recipients taken by the Intake
	Unforwarded []string    // external addresses dropped because outbound is unavailable
	// NotForwardedEAI: external addresses skipped because the envelope sender
	// is internationalized (UTF-8 local part, RFC 6531): its SRS form would
	// have a UTF-8 local part at our domain, which no bounce can reach. The
	// local copies are delivered as usual.
	NotForwardedEAI []string
	// NotForwardedJunk: external addresses skipped because the message is
	// junk (Envelope.Junk); junk is never forwarded.
	NotForwardedJunk []string
}

// Deliver files a prepared message for every local user of the routes and
// queues external alias targets, atomically. Each user gets one copy however
// many of their addresses were listed; the bytes are stored once (once per
// keyed user: their copy is sealed to their key after the rules stage, which
// like forwarding and vacation still sees the plaintext).
//
// It fails as a whole — nothing is stored — on any error other than a full
// mailbox. Recipients over quota are skipped and reported in the Result; if
// that leaves nobody, the error is store.ErrQuotaExceeded.
func (s *Service) Deliver(ctx context.Context, env Envelope, msg *store.Prepared) (*Result, error) {
	type target struct {
		user *store.User
		// rcpt is the envelope recipient the copy records (bestRoute) and
		// stores with the message (store.AppendParams.DeliveredTo).
		rcpt      string
		plan      *Plan
		mailboxID int64
		msg       *store.Prepared // msg, or its copy sealed for the user
	}
	type forward struct {
		rcpt string
		to   []string
	}
	var targets []*target
	var forwards []forward
	var taken, notEAI, notJunk []string
	seenExt := map[string]bool{}
	// A forward goes out with the sender's SRS form, which for an
	// internationalized sender has a UTF-8 local part at our domain: smtpin
	// refuses those (no address here has one), so the forward's bounces
	// could never come back. Skipped here rather than failing the whole
	// delivery, which would make the sender retry for days. smtpin refuses
	// forward-only recipients of such a sender at RCPT already.
	eaiSender := store.UTF8LocalPart(env.MailFrom)
	// One copy per user, however many of their addresses the envelope lists:
	// gather them all first, so neither the stored address nor the rules
	// depend on the envelope order.
	var order []int64
	byUser := map[int64][]*Route{}
	for _, r := range env.Routes {
		if r.Intake {
			taken = append(taken, r.Rcpt)
			continue
		}
		for _, uid := range r.Users {
			if _, ok := byUser[uid]; !ok {
				order = append(order, uid)
			}
			byUser[uid] = append(byUser[uid], r)
		}
		// Each external target gets one copy per envelope, however many of
		// the routes (two aliases, say) forward to it.
		var ext []string
		for _, addr := range r.External {
			if k := strings.ToLower(addr); !seenExt[k] {
				seenExt[k] = true
				ext = append(ext, addr)
			}
		}
		switch {
		case len(ext) == 0:
		case env.Junk:
			// Junk is never forwarded (internal/rules): an alias must not
			// relay spam to an outside mailbox and spend our reputation.
			notJunk = append(notJunk, ext...)
		case eaiSender:
			notEAI = append(notEAI, ext...)
		default:
			forwards = append(forwards, forward{r.Rcpt, ext})
		}
	}
	rules := s.getRules()
	receipt := s.getReceipt()
	for _, uid := range order {
		u, err := s.st.UserByID(ctx, uid)
		if errors.Is(err, store.ErrNotFound) {
			continue // deleted since the address was resolved
		} else if err != nil {
			return nil, err
		}
		best, err := s.bestRoute(ctx, byUser[uid])
		if err != nil {
			return nil, err
		}
		t := &target{user: u, rcpt: best.Rcpt, plan: &Plan{}}
		if rules != nil && !env.SkipRules {
			var rcpts []string
			for _, r := range byUser[uid] {
				if !slices.Contains(rcpts, r.Rcpt) {
					rcpts = append(rcpts, r.Rcpt)
				}
			}
			p, err := safePlan(ctx, rules, RuleInput{User: u, Rcpt: best.Rcpt, Rcpts: rcpts, MailFrom: env.MailFrom, Message: msg,
				Junk: env.Junk, Source: env.Source, Auth: env.Auth})
			if err != nil {
				return nil, fmt.Errorf("delivery: rules for %s: %w", best.Rcpt, err)
			}
			if p != nil {
				t.plan = p
			}
		}
		if !t.plan.Discard {
			if t.mailboxID, err = s.targetMailbox(ctx, u.ID, t.plan, env.Junk); err != nil {
				return nil, fmt.Errorf("delivery: user %d: %w", u.ID, err)
			}
			// Encrypting holds no lock: done here, not in the transaction.
			if t.msg, err = s.st.SealFor(ctx, msg, u.ID); err != nil {
				return nil, fmt.Errorf("delivery: seal for user %d: %w", u.ID, err)
			}
			if t.msg != msg {
				defer t.msg.Close()
			}
		}
		targets = append(targets, t)
	}

	var intakeWrite func(context.Context, *store.Tx) error
	var intakeDone func()
	if len(taken) > 0 {
		in := s.getIntake()
		if in == nil {
			return nil, fmt.Errorf("delivery: no intake for %v", taken)
		}
		var err error
		intakeWrite, intakeDone, err = in.Take(ctx, IntakeInput{Rcpts: taken, MailFrom: env.MailFrom, Message: msg,
			Junk: env.Junk, Source: env.Source, Auth: env.Auth, RemoteIP: env.RemoteIP})
		if err != nil {
			return nil, fmt.Errorf("delivery: intake: %w", err)
		}
	}

	var res *Result
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		res = &Result{NotForwardedEAI: notEAI, NotForwardedJunk: notJunk}
		if len(taken) > 0 {
			if intakeWrite != nil {
				if err := intakeWrite(ctx, tx); err != nil {
					return fmt.Errorf("delivery: intake: %w", err)
				}
			}
			res.Taken = taken
		}
		for _, t := range targets {
			var m *store.Message
			if !t.plan.Discard {
				kw := t.plan.Keywords
				if env.Junk && t.plan.Mailbox == "" && t.plan.SpecialUse == "" {
					kw = append(append([]string(nil), kw...), "$Junk")
				}
				var err error
				m, err = tx.AppendMessage(ctx, store.AppendParams{MailboxID: t.mailboxID, Message: t.msg, Flags: t.plan.Flags,
					Keywords: kw, IgnoreQuota: env.IgnoreQuota, DeliveredTo: t.rcpt})
				if errors.Is(err, store.ErrQuotaExceeded) {
					res.OverQuota = append(res.OverQuota, Delivered{UserID: t.user.ID, Rcpt: t.rcpt})
					continue
				} else if err != nil {
					return fmt.Errorf("delivery: user %d: %w", t.user.ID, err)
				}
			}
			if t.plan.After != nil {
				if err := safeAfter(ctx, t.plan.After, tx, m); err != nil {
					return fmt.Errorf("delivery: rules for user %d: %w", t.user.ID, err)
				}
			}
			d := Delivered{UserID: t.user.ID, Rcpt: t.rcpt, Message: m}
			if receipt != nil {
				if err := receipt(ctx, tx, d); err != nil {
					s.log.Warn("receipt hook failed", "user", t.user.ID, "err", err)
				}
			}
			res.Delivered = append(res.Delivered, d)
		}
		for _, f := range forwards {
			_, err := s.out.SubmitTx(ctx, tx, submit.Submission{Kind: submit.KindForward, MailFrom: env.MailFrom,
				Rcpts: f.to, Message: msg, ForwardedFor: f.rcpt, Source: "alias", OriginAuth: env.Auth})
			if errors.Is(err, submit.ErrUnavailable) {
				res.Unforwarded = append(res.Unforwarded, f.to...)
				continue
			} else if err != nil {
				return fmt.Errorf("delivery: forward for %s: %w", f.rcpt, err)
			}
			res.Forwarded = append(res.Forwarded, f.to...)
		}
		// Junk for forward-only addresses is accepted and dropped: refusing
		// it temporarily would only make the sender retry for days.
		if len(res.Delivered) == 0 && len(res.Forwarded) == 0 && len(res.Taken) == 0 && len(res.NotForwardedJunk) == 0 {
			if len(res.OverQuota) > 0 {
				return store.ErrQuotaExceeded
			}
			return ErrNothingDelivered
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if intakeDone != nil {
		intakeDone()
	}
	for _, d := range res.OverQuota {
		s.log.Warn("recipient skipped: over quota", "rcpt", d.Rcpt, "user", d.UserID)
	}
	if len(res.Unforwarded) > 0 {
		s.log.Warn("external forward dropped: outbound unavailable", "targets", len(res.Unforwarded))
	}
	if len(res.NotForwardedJunk) > 0 {
		s.log.Info("external forward skipped: junk", "targets", len(res.NotForwardedJunk))
	}
	if len(res.NotForwardedEAI) > 0 {
		s.log.Warn("external forward skipped: internationalized sender", "targets", len(res.NotForwardedEAI))
	}
	return res, nil
}

// bestRoute picks, of the routes that reach one user, the recipient their
// single copy records: the client answers from it (docs/ARCHITECTURE.md 5b).
// A hide-my-email alias always wins, so a guessed account address, an
// ordinary alias or a catch-all match in the same envelope never takes its
// place and unmasks it. Otherwise: the exact mailbox address, then an
// ordinary alias, then a catch-all match. Ties go to the lowest address, so
// the envelope order never matters.
func (s *Service) bestRoute(ctx context.Context, routes []*Route) (*Route, error) {
	if len(routes) == 1 {
		return routes[0], nil
	}
	hidden := s.getHidden()
	rank := func(r *Route) (int, error) {
		if hidden != nil {
			ok, err := hidden(ctx, r.Rcpt)
			if err != nil {
				return 0, fmt.Errorf("delivery: alias check: %w", err)
			}
			if ok {
				return 0, nil
			}
		}
		switch r.Kind {
		case store.AddressAlias:
			return 2, nil
		case store.AddressCatchAll:
			return 3, nil
		default: // mailbox address, or a route not resolved from an address
			return 1, nil
		}
	}
	var best *Route
	bestRank := 0
	for _, r := range routes {
		k, err := rank(r)
		if err != nil {
			return nil, err
		}
		if best == nil || k < bestRank || (k == bestRank && r.Rcpt < best.Rcpt) {
			best, bestRank = r, k
		}
	}
	return best, nil
}

// A panicking rule must defer the message, not take down the connection or
// (worse) be mistaken for "no rules": mail is never lost to a rules bug.
func safePlan(ctx context.Context, r Rules, in RuleInput) (p *Plan, err error) {
	defer func() {
		if v := recover(); v != nil {
			p, err = nil, fmt.Errorf("rules panicked: %v", v)
		}
	}()
	return r.Plan(ctx, in)
}

func safeAfter(ctx context.Context, after func(context.Context, *store.Tx, *store.Message) error, tx *store.Tx, m *store.Message) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("rules panicked: %v", v)
		}
	}()
	return after(ctx, tx, m)
}

// targetMailbox resolves where a plan files the message. Any problem with
// the planned mailbox falls back to INBOX: mail must not be lost because a
// filter names a folder that cannot exist.
func (s *Service) targetMailbox(ctx context.Context, userID int64, p *Plan, junk bool) (int64, error) {
	if p.Mailbox != "" {
		mb, err := s.st.MailboxByName(ctx, userID, p.Mailbox)
		if errors.Is(err, store.ErrNotFound) {
			mb, err = s.st.CreateMailbox(ctx, userID, p.Mailbox, "")
			if errors.Is(err, store.ErrExists) { // created concurrently
				mb, err = s.st.MailboxByName(ctx, userID, p.Mailbox)
			}
		}
		if err == nil {
			return mb.ID, nil
		}
		s.log.Warn("rule mailbox unusable, using INBOX", "user", userID, "mailbox", p.Mailbox, "err", err)
	}
	role := p.SpecialUse
	if role == "" && p.Mailbox == "" && junk {
		role = store.SpecialJunk
	}
	if role != "" && role != store.SpecialInbox {
		if mb, err := s.st.MailboxBySpecialUse(ctx, userID, role); err == nil {
			return mb.ID, nil
		} else if !errors.Is(err, store.ErrNotFound) {
			return 0, err
		}
	}
	mb, err := s.st.MailboxBySpecialUse(ctx, userID, store.SpecialInbox)
	if err != nil {
		return 0, err
	}
	return mb.ID, nil
}
