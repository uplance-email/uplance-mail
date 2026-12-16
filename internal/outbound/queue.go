package outbound

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"uplancemail/internal/aliases"
	"uplancemail/internal/auth"
	"uplancemail/internal/delivery"
	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/rules/srs"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
	"uplancemail/internal/wkd"
)

// Event types published on the bus.
const (
	EventQueued  events.Type = "outbound.queued"  // to the sender; also wakes the queue runner
	EventFailed  events.Type = "outbound.failed"  // to the sender: a recipient bounced
	EventDelayed events.Type = "outbound.delayed" // to the sender: still retrying after DelayNotify
	EventFlagged events.Type = "outbound.flagged" // to every moderator (moderatorIDs): a user crossed the bounce threshold
)

// Queue implements submit.Submitter on top of the outbound_* tables and
// delivers what it accepted (see worker.go).
type Queue struct {
	st   *store.Store
	dl   *delivery.Service
	out  submit.Submitter // a.Outbound: DSNs are queued through the same path
	bus  *events.Bus
	log  *slog.Logger
	opts Options
	lim  limitOptions // abuse caps (billing.go)
	now  func() time.Time

	netMu sync.RWMutex
	net   netDeps

	srsMu        sync.Mutex
	srsSecretEnv string   // UPLANCEMAIL_RULES_SRS_SECRET
	srs          *srs.SRS // nil until the shared secret exists (see forwardSender)

	wake   chan struct{}
	run    runner
	keys   keyCache
	sts    stsCache
	tlsBad tlsMemo
	api    *httpapi.Server
	spam   *spamGuard // outbound spam block (spamscan.go, spamflow.go)
	// heldBusy: a maintainHeld round is running (heldexpiry.go).
	heldBusy atomic.Bool

	// One-click unsubscribe (unsubscribe.go): the links' base URL (""
	// = no links), the client rate limits and the keys.
	publicURL  string
	auth       *auth.Service
	unsubMu    sync.Mutex
	unsubKey   *unsubKeys
	spfInclude string // shown on the pools page (sendpool.SPFInclude)
}

func newQueue(st *store.Store, dl *delivery.Service, out submit.Submitter, bus *events.Bus, log *slog.Logger, opts Options) *Queue {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	q := &Queue{st: st, dl: dl, out: out, bus: bus, log: log, opts: opts, lim: defaultLimitOptions(), now: time.Now, wake: make(chan struct{}, 1)}
	q.spam = newSpamGuard(st, nil, log)
	q.run.init(opts)
	return q
}

// setNet replaces the network dependencies (tests install fakes).
func (q *Queue) setNet(n netDeps) {
	q.netMu.Lock()
	q.net = n
	q.netMu.Unlock()
}

func (q *Queue) getNet() netDeps {
	q.netMu.RLock()
	defer q.netMu.RUnlock()
	return q.net
}

// Wake makes the runner scan the queue now.
func (q *Queue) Wake() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// Submit queues the message in its own transaction. KindUser mail is
// spam-scanned first (preScan), outside the transaction.
func (q *Queue) Submit(ctx context.Context, sub submit.Submission) (r submit.Receipt, err error) {
	if sub, err = q.alignEnvelope(ctx, sub); err != nil {
		return submit.Receipt{}, err
	}
	pre, ran, err := q.preScan(ctx, sub)
	if err != nil {
		return submit.Receipt{}, err
	}
	err = q.st.Write(ctx, func(tx *store.Tx) error {
		r, err = q.submitTx(ctx, tx, sub, pre, sub.Kind == submit.KindUser && ran)
		return err
	})
	if err == nil {
		q.Wake()
	}
	return r, err
}

// SubmitTx validates the submission and writes the queue rows inside the
// caller's transaction. It reads the store (send-as checks, limits) but
// never touches the network.
func (q *Queue) SubmitTx(ctx context.Context, tx *store.Tx, sub submit.Submission) (submit.Receipt, error) {
	return q.submitTx(ctx, tx, sub, nil, false)
}

// submitTx is SubmitTx with the spam scan result of Submit (pre; scanned
// tells whether preScan ran, see spamAfterInsert).
func (q *Queue) submitTx(ctx context.Context, tx *store.Tx, sub submit.Submission, pre *scanResult, scanned bool) (submit.Receipt, error) {
	if sub.Message == nil {
		return submit.Receipt{}, fmt.Errorf("outbound: submission without a message")
	}
	sub, err := q.alignEnvelope(ctx, sub) // again for SubmitTx callers
	if err != nil {
		return submit.Receipt{}, err
	}
	rcpts, err := normalizeRcpts(sub.Rcpts)
	if err != nil {
		return submit.Receipt{}, err
	}
	if len(rcpts) == 0 {
		return submit.Receipt{}, submit.ErrNoRecipients
	}
	mailFrom := strings.TrimSpace(strings.Trim(strings.TrimSpace(sub.MailFrom), "<>"))
	if mailFrom != "" {
		if mailFrom, err = normalizeAddr(mailFrom); err != nil {
			return submit.Receipt{}, fmt.Errorf("%w: malformed envelope sender", submit.ErrSenderRefused)
		}
	}
	meta := sub.Message.Meta
	if meta == nil {
		meta = &mailmsg.Meta{}
	}

	// billTo pays for the recipients and the queued bytes (BillTo, else the
	// sender's billing user, else the owner of the forwarding address).
	billTo := sub.BillTo
	originSender := ""
	pool := "" // sending pool (pools.go)
	var skip suppressed
	switch sub.Kind {
	case submit.KindUser:
		if billTo <= 0 {
			if billTo, err = billingUser(ctx, tx, sub.UserID); err != nil {
				return submit.Receipt{}, err
			}
		}
		if pool, err = q.choosePool(ctx, sub.UserID, billTo, mailFrom, meta, sub.Message, len(rcpts)); err != nil {
			return submit.Receipt{}, err
		}
		applies := pool != ""
		if !applies {
			if applies, err = q.suppressionApplies(ctx, sub.UserID, billTo, sub.Message, len(rcpts)); err != nil {
				return submit.Receipt{}, err
			}
		}
		if applies {
			// Recipients who unsubscribed from (or hard-bounced) the paying
			// account's pool mail are left out before the limits count them.
			all := rcpts
			if rcpts, skip, err = q.dropSuppressed(ctx, tx, billTo, rcpts); err != nil {
				return submit.Receipt{}, err
			}
			if len(rcpts) == 0 {
				return submit.Receipt{}, &submit.RecipientError{Rcpt: truncate(all[0], 100), Reason: skip.reason(), Code: skip.code()}
			}
		}
		if err := q.checkUser(ctx, tx, sub.UserID, billTo, mailFrom, meta, rcpts, pool); err != nil {
			return submit.Receipt{}, err
		}
	case submit.KindForward:
		originSender = mailFrom
		if isSRS(mailFrom) {
			if codec := q.srsCodec(ctx); codec != nil {
				if orig, err := codec.Reverse(mailFrom); err == nil {
					originSender = orig
				}
			}
		}
		fwd := ""
		if sub.ForwardedFor != "" {
			if n, err := normalizeAddr(sub.ForwardedFor); err == nil {
				fwd = n
			}
		}
		if billTo <= 0 && fwd != "" {
			if billTo, err = forwardOwner(ctx, tx, fwd); err != nil {
				return submit.Receipt{}, err
			}
		}
		if billTo <= 0 && sub.UserID > 0 {
			if billTo, err = billingUser(ctx, tx, sub.UserID); err != nil {
				return submit.Receipt{}, err
			}
		}
		if err := q.meterForward(ctx, tx, billTo, int64(len(rcpts))); err != nil {
			return submit.Receipt{}, err
		}
		if mailFrom != "" && !isSRS(mailFrom) && fwd != "" {
			mailFrom = q.forwardSender(ctx, mailFrom, fwd)
		}
	case submit.KindSystem:
		// Mail on behalf of a user (vacation replies) is charged to that
		// user's send limits; DSNs are never refused.
		chargeSend := sub.Source != "dsn"
		if submit.OnBehalf(sub.Kind, sub.Source, sub.UserID) {
			// Booking mail goes to people outside: the account's own
			// checks apply (submit.SourceBooking).
			if err := q.checkOnBehalf(ctx, tx, sub.UserID); err != nil {
				return submit.Receipt{}, err
			}
			if billTo <= 0 {
				billTo = sub.UserID
			}
			// A request mail goes to an address nobody verified: its volume
			// is the booking module's to cap, not the user's send limits.
			chargeSend = sub.Source != submit.SourceBookingRequest
		}
		if billTo > 0 && chargeSend {
			if err := q.checkSendLimits(ctx, tx, billTo, int64(len(rcpts))); err != nil {
				return submit.Receipt{}, err
			}
			if err := tx.RecordRateEvents(ctx, sendBucket(billTo), len(rcpts)); err != nil {
				return submit.Receipt{}, err
			}
		}
	default:
		return submit.Receipt{}, fmt.Errorf("outbound: unknown submission kind %q", sub.Kind)
	}
	if sub.Source != "dsn" {
		if err := q.checkQueueBytes(ctx, tx, billTo, sub.Message.Size); err != nil {
			return submit.Receipt{}, err
		}
	}

	add, msgID, err := q.missingHeaders(sub.Message, meta)
	if err != nil {
		return submit.Receipt{}, err
	}
	var headerFrom string
	if len(meta.From) > 0 {
		headerFrom = meta.From[0].Email
	}
	if sub.Kind == submit.KindUser && len(meta.From) == 1 {
		ac, err := q.autocrypt(ctx, sub, headerFrom)
		if err != nil {
			return submit.Receipt{}, err
		}
		add += ac
	}
	// Pool mail without a List-Unsubscribe of its own gets a personal
	// one-click link per remote recipient (unsubscribe.go).
	unsub := false
	if pool != "" && q.publicURL != "" {
		h, err := readHeader(sub.Message)
		if err != nil {
			return submit.Receipt{}, err
		}
		unsub = !h.Has("List-Unsubscribe")
	}
	blobID, err := tx.RetainBlob(ctx, sub.Message)
	if err != nil {
		return submit.Receipt{}, err
	}
	hidden := q.hiddenSubmission(ctx, sub, mailFrom, rcpts)
	now := q.now().UnixMilli()
	res, err := tx.ExecContext(ctx, `INSERT INTO outbound_messages (kind, user_id, mail_from, header_from, subject, msg_id, add_headers,
		blob_id, size, source, forwarded_for, pending, created_at, bill_to, origin_spf, origin_dmarc, origin_sender, hidden, pool, unsub)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, // no client address (privacy)
		string(sub.Kind), sub.UserID, mailFrom, headerFrom, truncate(meta.Subject, 300), msgID, add, blobID, sub.Message.Size,
		truncate(sub.Source, 40), truncate(sub.ForwardedFor, 320), len(rcpts), now,
		max(billTo, 0), truncate(sub.OriginAuth.SPF, 20), truncate(sub.OriginAuth.DMARC, 20), truncate(originSender, 320), hidden, pool, unsub)
	if err != nil {
		return submit.Receipt{}, fmt.Errorf("outbound: queue insert: %w", err)
	}
	id, _ := res.LastInsertId()
	for _, r := range rcpts {
		if _, err := tx.ExecContext(ctx, `INSERT INTO outbound_rcpts (message_id, rcpt, domain, next_attempt_at) VALUES (?, ?, ?, ?)`,
			id, r, domainOf(r), now); err != nil {
			return submit.Receipt{}, fmt.Errorf("outbound: queue insert: %w", err)
		}
	}
	if err := q.spamAfterInsert(ctx, tx, id, sub, mailFrom, meta.Subject, len(rcpts), pre, scanned, hidden); err != nil {
		return submit.Receipt{}, err
	}
	if err := bumpDaily(ctx, tx, q.now(), "submitted", len(rcpts)); err != nil {
		return submit.Receipt{}, err
	}
	tx.Emit(events.Event{Type: EventQueued, UserID: sub.UserID, Data: map[string]any{"queueId": id}})
	if n := skip.unsubscribed + skip.undeliverable; n > 0 {
		if err := bumpDaily(ctx, tx, q.now(), "suppressed", n); err != nil {
			return submit.Receipt{}, err
		}
		tx.Emit(events.Event{Type: EventSuppressed, UserID: sub.UserID,
			Data: map[string]any{"queueId": id, "skipped": skip.unsubscribed, "undeliverable": skip.undeliverable}})
	}
	return submit.Receipt{ID: id, Skipped: skip.unsubscribed, Undeliverable: skip.undeliverable}, nil
}

// checkOnBehalf refuses system mail on behalf of a user (booking pages)
// like the user's own: the account must be active, its sending neither
// suspended nor held for review (outbound_flags).
func (q *Queue) checkOnBehalf(ctx context.Context, tx *store.Tx, userID int64) error {
	var status string
	err := tx.QueryRowContext(ctx, `SELECT status FROM users WHERE id = ?`, userID).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && status != store.UserActive) {
		return submit.ErrSenderRefused
	} else if err != nil {
		return err
	}
	if err := checkSuspended(ctx, tx, userID); err != nil {
		return err
	}
	var held int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM outbound_flags WHERE user_id = ? AND cleared_at = 0`, userID).Scan(&held)
	if err == nil {
		return &submit.LimitError{Limit: "day", Max: 0}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return nil
}

// hiddenSubmission reports whether a submission must not be tied to its
// user in admin views (docs/ARCHITECTURE.md 5b): sent from a hide-my-email
// alias (envelope or any header From, +tag included), a forward of mail an
// alias received, or system mail (a DSN) addressed to one. A lookup error
// counts as hidden: the views then leave the user out.
func (q *Queue) hiddenSubmission(ctx context.Context, sub submit.Submission, mailFrom string, rcpts []string) bool {
	check := []string{mailFrom, sub.MailFrom, sub.ForwardedFor}
	if sub.Message != nil && sub.Message.Meta != nil {
		for _, f := range sub.Message.Meta.From {
			check = append(check, f.Email)
		}
	}
	if sub.Kind == submit.KindSystem {
		check = append(check, rcpts...)
	}
	for _, a := range check {
		a = strings.TrimSpace(strings.Trim(strings.TrimSpace(a), "<>"))
		if a == "" {
			continue
		}
		if issued, err := aliases.Issued(ctx, q.st, a); issued || err != nil {
			return true
		}
	}
	return false
}

// forwardSender picks the envelope sender of an alias forward (rules
// already passes SRS senders, which are kept as given). With the SRS secret
// shared with the rules module (UPLANCEMAIL_RULES_SRS_SECRET or setting
// "rules.srs_secret") the original sender is SRS-rewritten onto the
// forwarding domain, so SPF passes at the destination and bounces find their
// way back through the rules' SRS address hook. Until that secret exists the
// forwarding address itself is used (SPF passes; bounces go to the alias).
func (q *Queue) forwardSender(ctx context.Context, mailFrom, forwardedFor string) string {
	if isSRS(mailFrom) {
		return mailFrom
	}
	if codec := q.srsCodec(ctx); codec != nil {
		if s, err := codec.Forward(mailFrom, domainOf(forwardedFor)); err == nil {
			// The SRS form of an internationalized sender would have a UTF-8
			// local part here, which smtpin refuses (no address on this
			// server has one): its bounces could not come back.
			if n, err := normalizeAddr(s); err == nil && !store.UTF8LocalPart(n) {
				return n
			}
		}
	}
	return forwardedFor
}

// srsCodec returns the SRS codec once the shared secret is available. It
// never creates the secret: the rules module owns it.
func (q *Queue) srsCodec(ctx context.Context) *srs.SRS {
	q.srsMu.Lock()
	defer q.srsMu.Unlock()
	if q.srs != nil {
		return q.srs
	}
	secret := q.srsSecretEnv
	if secret == "" {
		v, ok, err := q.st.GetSetting(ctx, "rules.srs_secret")
		if err != nil || !ok || v == "" {
			return nil
		}
		secret = v
	}
	q.srs = srs.New([]byte(secret))
	return q.srs
}

// checkUser applies the KindUser policy: active user, send-as for the
// envelope and header senders, the hold flag, recipient limits. The send
// bucket and hour/day limits are those of billTo (see billingUser), so
// mailboxes on a user-owned domain share their owner's limits.
//
// Pool mail (pool != "") is counted against the paying account's pool
// limits in a bucket of its own; all other mail against the normal limits,
// so a bulk account's volume never carries over to the main address.
func (q *Queue) checkUser(ctx context.Context, tx *store.Tx, userID, billTo int64, mailFrom string, meta *mailmsg.Meta, rcpts []string, pool string) error {
	if userID <= 0 || mailFrom == "" {
		return submit.ErrSenderRefused
	}
	u, err := q.st.UserByID(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return submit.ErrSenderRefused
	} else if err != nil {
		return err
	}
	if u.Status != store.UserActive {
		return submit.ErrSenderRefused
	}
	if err := checkSuspended(ctx, tx, userID); err != nil {
		return err
	}
	// One From and at most one Sender (RFC 5322): a second one would be
	// shown by some clients and DKIM-signed with the account's domain.
	if len(meta.From) == 0 || meta.FromFields > 1 || meta.SenderFields > 1 {
		return submit.ErrSenderRefused
	}
	senders := []string{mailFrom}
	for _, a := range meta.From {
		senders = append(senders, a.Email)
	}
	for _, a := range meta.Sender {
		senders = append(senders, a.Email)
	}
	for _, s := range senders {
		ok, err := q.st.CanSendAs(ctx, userID, s)
		if err != nil {
			return err
		}
		if !ok {
			return submit.ErrSenderRefused
		}
	}
	// Mail from one of the user's aliases (after alignEnvelope the envelope
	// sender is the alias whenever the header names one): refused once the
	// alias is blocked; its recipients count for the alias's bounce rate.
	alias, blocked, err := senderAlias(ctx, tx, userID, mailFrom)
	if err != nil {
		return err
	}
	if blocked {
		return &SpamError{Suspended: true, AliasBlocked: true, Message: aliasBlockedMessage}
	}
	if q.opts.HoldFlagged {
		var held int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM outbound_flags WHERE user_id = ? AND cleared_at = 0`, userID).Scan(&held)
		if err == nil {
			return &submit.LimitError{Limit: "day", Max: 0}
		} else if err != sql.ErrNoRows {
			return err
		}
	}
	lim, err := q.st.UserLimits(ctx, userID)
	if err != nil {
		return err
	}
	n := int64(len(rcpts))
	if lim.MaxRcpts != store.Unlimited && n > lim.MaxRcpts {
		return &submit.LimitError{Limit: "recipients", Max: lim.MaxRcpts}
	}
	bucket := sendBucket(billTo)
	if pool != "" {
		bucket = poolSendBucket(billTo)
		if err := q.checkPoolSendLimits(ctx, tx, billTo, n); err != nil {
			return err
		}
	} else if err := q.checkSendLimits(ctx, tx, billTo, n); err != nil {
		return err
	}
	// Unknown local recipients are refused up front: the user sees the
	// error right away instead of a bounce. A UTF-8 local part is unknown
	// here even under a catch-all (no address on this server has one).
	for _, r := range rcpts {
		if _, err := q.dl.Resolve(ctx, r); errors.Is(err, delivery.ErrNoSuchUser) || (err == nil && store.UTF8LocalPart(r)) {
			return &submit.RecipientError{Rcpt: r, Reason: "no such user here"}
		}
	}
	if alias != "" {
		if err := tx.RecordRateEvents(ctx, aliasSendBucket(alias), len(rcpts)); err != nil {
			return err
		}
	}
	return tx.RecordRateEvents(ctx, bucket, len(rcpts))
}

func sendBucket(userID int64) string     { return fmt.Sprintf("outbound:user:%d", userID) }
func poolSendBucket(userID int64) string { return fmt.Sprintf("outbound:pool:%d", userID) }
func bounceBucket(userID int64) string   { return fmt.Sprintf("outbound:bounce:%d", userID) }

// missingHeaders returns the header fields to prepend (Date, Message-ID)
// and the message's Message-ID.
func (q *Queue) missingHeaders(p *store.Prepared, meta *mailmsg.Meta) (add, msgID string, err error) {
	hasDate, hasID := !meta.Date.IsZero(), meta.MessageID != ""
	if !hasDate || !hasID {
		// The parser drops unparseable values; look at the raw header so we
		// never add a second field.
		h, err := readHeader(p)
		if err != nil {
			return "", "", err
		}
		hasDate = hasDate || h.Has("Date")
		hasID = hasID || h.Has("Message-Id")
	}
	var b strings.Builder
	if !hasDate {
		b.WriteString("Date: " + q.now().Format(time.RFC1123Z) + "\r\n")
	}
	msgID = meta.MessageID
	if !hasID {
		msgID = newMessageID(q.opts.Hostname)
		b.WriteString("Message-ID: <" + msgID + ">\r\n")
	}
	return b.String(), msgID, nil
}

// autocrypt returns the Autocrypt header field for a user's mail
// (internal/wkd, docs/E2EE.md): only with an active key whose user IDs
// contain the From address, when the user did not switch it off, and when
// the client did not add its own. It is added before DKIM signs the
// message ("Autocrypt" is in dkimHeaders).
func (q *Queue) autocrypt(ctx context.Context, sub submit.Submission, from string) (string, error) {
	ac, err := wkd.AutocryptHeader(ctx, q.st, sub.UserID, from)
	if err != nil || ac == "" {
		return "", err
	}
	h, err := readHeader(sub.Message)
	if err != nil {
		return "", err
	}
	if h.Has("Autocrypt") {
		return "", nil
	}
	return ac, nil
}

func newMessageID(host string) string {
	var b [16]byte
	rand.Read(b[:])
	if host == "" {
		host = "localhost"
	}
	return hex.EncodeToString(b[:]) + "@" + host
}

// normalizeRcpts validates, normalizes (lowercase domain) and deduplicates.
func normalizeRcpts(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, r := range in {
		r = strings.Trim(strings.TrimSpace(r), "<>")
		if r == "" {
			continue
		}
		n, err := normalizeAddr(r)
		if err != nil {
			return nil, &submit.RecipientError{Rcpt: truncate(r, 100), Reason: "malformed address"}
		}
		if k := strings.ToLower(n); !seen[k] {
			seen[k] = true
			out = append(out, n)
		}
	}
	if len(out) > 1000 {
		return nil, &submit.LimitError{Limit: "recipients", Max: 1000}
	}
	return out, nil
}

// normalizeAddr checks an envelope address and lowercases its domain
// (A-labels for an IDN: DNS and the remote server get the ASCII form). The
// local part keeps its case (it is significant to the remote system); a
// UTF-8 one (RFC 6531) is sent with SMTPUTF8 (remote.go).
func normalizeAddr(addr string) (string, error) {
	if len(addr) > 254 || strings.ContainsAny(addr, " \t\r\n<>()[],;:\\\"") {
		return "", errors.New("malformed address")
	}
	i := strings.LastIndexByte(addr, '@')
	if i <= 0 || i == len(addr)-1 || !store.SendableLocalPart(addr[:i]) {
		return "", errors.New("malformed address")
	}
	dom, err := store.NormalizeDomain(addr[i+1:])
	if err != nil {
		return "", err
	}
	if out := addr[:i] + "@" + dom; len(out) <= 254 {
		return out, nil
	}
	return "", errors.New("malformed address") // the A-labels made it too long
}

func domainOf(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		return strings.ToLower(addr[i+1:])
	}
	return ""
}

func isSRS(addr string) bool {
	l := strings.ToUpper(addr)
	return strings.HasPrefix(l, "SRS0=") || strings.HasPrefix(l, "SRS1=")
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// bumpDaily increments a per-day counter.
func bumpDaily(ctx context.Context, tx *store.Tx, at time.Time, metric string, n int) error {
	if n == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO outbound_daily (day, metric, n) VALUES (?, ?, ?)
		ON CONFLICT (day, metric) DO UPDATE SET n = n + excluded.n`, at.UTC().Format("2006-01-02"), metric, n)
	return err
}
