package outbound

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/delivery"
	"uplancemail/internal/events"
	"uplancemail/internal/outbound/sendpool"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// maxRcptsPerTxn bounds the recipients of one SMTP transaction (RFC 5321
// requires servers to accept at least 100).
const maxRcptsPerTxn = 100

// runner holds the scheduler state. Pool mail (pools.go) has a budget of
// its own (pool, and per-domain counts under poolKey), so a big send never
// takes the slots of the main address's mail.
type runner struct {
	global    chan struct{}
	pool      chan struct{}
	mu        sync.Mutex
	inflight  map[int64]bool // rcpt ids being attempted
	perDomain map[string]int
	wg        sync.WaitGroup
	// stopping is set (under mu) when shutdown starts waiting for wg. Every
	// wg.Add happens under mu after checking it, so no attempt can start
	// that the shutdown would not wait for (Add racing Wait is a WaitGroup
	// misuse the race detector reports).
	stopping bool
}

// track registers one background job with wg, or reports false once
// shutdown has begun.
func (r *runner) track() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopping {
		return false
	}
	r.wg.Add(1)
	return true
}

func (r *runner) init(o Options) {
	r.global = make(chan struct{}, o.Workers)
	r.pool = make(chan struct{}, max(o.PoolWorkers, 1))
	r.inflight = map[int64]bool{}
	r.perDomain = map[string]int{}
}

// poolKey is the per-domain counter of pool deliveries to domain.
func poolKey(domain string) string { return "pool\x00" + domain }

// qmessage is a row of outbound_messages.
type qmessage struct {
	ID           int64
	Kind         submit.Kind
	UserID       int64
	MailFrom     string
	HeaderFrom   string
	Subject      string
	MsgID        string
	AddHeaders   string
	BlobID       int64 // 0 = released
	Size         int64
	Source       string
	ForwardedFor string
	Hidden       bool // see Queue.hiddenSubmission
	Pending      int
	CreatedAt    time.Time
	BillTo       int64
	OriginAuth   submit.SenderAuth // KindForward: inbound verdict of the forwarded message
	OriginSender string            // KindForward: envelope sender before SRS rewriting
	Pool         string            // sending pool ("" = the main address; pools.go)
	Unsub        bool              // add a one-click unsubscribe link per remote copy (unsubscribe.go)
}

// qrcpt is a row of outbound_rcpts picked for an attempt.
type qrcpt struct {
	ID            int64
	MessageID     int64
	Rcpt, Domain  string
	Attempts      int
	DelayNotified bool
	Wait          time.Duration // held back by the warm-up cap so far (wait_ms)
}

func (q *Queue) loadMessage(ctx context.Context, id int64) (*qmessage, error) {
	m := &qmessage{ID: id}
	var blob sql.NullInt64
	var created int64
	var kind string
	err := q.st.Reader().QueryRowContext(ctx, `SELECT kind, user_id, mail_from, header_from, subject, msg_id, add_headers, blob_id, size,
		source, forwarded_for, pending, created_at, bill_to, origin_spf, origin_dmarc, origin_sender, hidden, pool, unsub
		FROM outbound_messages WHERE id = ?`,
		id).Scan(&kind, &m.UserID, &m.MailFrom, &m.HeaderFrom, &m.Subject, &m.MsgID, &m.AddHeaders, &blob, &m.Size, &m.Source,
		&m.ForwardedFor, &m.Pending, &created, &m.BillTo, &m.OriginAuth.SPF, &m.OriginAuth.DMARC, &m.OriginSender, &m.Hidden,
		&m.Pool, &m.Unsub)
	if err == sql.ErrNoRows {
		return nil, store.ErrNotFound
	} else if err != nil {
		return nil, err
	}
	m.Kind, m.BlobID, m.CreatedAt = submit.Kind(kind), blob.Int64, time.UnixMilli(created)
	return m, nil
}

// loop runs until ctx ends: scans for due recipients and maintains tables.
func (q *Queue) loop(ctx context.Context) {
	sub := q.bus.SubscribeAll(256)
	defer sub.Close()
	go func() {
		for ev := range sub.C {
			if ev.Type == EventQueued {
				q.Wake()
			}
		}
	}()
	poll := time.NewTicker(q.opts.Poll)
	defer poll.Stop()
	maint := time.NewTicker(time.Hour)
	defer maint.Stop()
	for {
		q.scanPending(ctx)
		q.scan(ctx)
		select {
		case <-ctx.Done():
			return
		case <-q.wake:
		case <-poll.C:
		case <-maint.C:
			q.maintain(ctx)
		}
	}
}

// waitIdle blocks until running attempts finish or ctx ends.
func (q *Queue) waitIdle(ctx context.Context) error {
	q.run.mu.Lock()
	q.run.stopping = true
	q.run.mu.Unlock()
	done := make(chan struct{})
	go func() { q.run.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// scan starts attempts for due recipients within the concurrency limits:
// the main address's mail and pool mail each in their own pass, with their
// own row window and slots, so a big pool send never delays private mail.
func (q *Queue) scan(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	q.scanLane(ctx, false)
	q.scanLane(ctx, true)
}

func (q *Queue) scanLane(ctx context.Context, pooled bool) {
	now := q.now()
	lane := "m.pool = ''"
	if pooled {
		lane = "m.pool <> ''"
	}
	rows, err := q.st.Reader().QueryContext(ctx, `SELECT r.id, r.message_id, r.rcpt, r.domain, r.attempts, r.delay_notified, r.wait_ms,
		m.pool, m.unsub FROM outbound_rcpts r JOIN outbound_messages m ON m.id = r.message_id
		WHERE r.status = 'queued' AND r.next_attempt_at <= ? AND m.hold = '' -- held or not yet spam-scanned mail waits
		AND `+lane+` ORDER BY r.next_attempt_at, r.id LIMIT 1000`, now.UnixMilli())
	if err != nil {
		if ctx.Err() == nil {
			q.log.Warn("queue scan failed", "err", err)
		}
		return
	}
	type key struct {
		msg    int64
		domain string
	}
	type info struct {
		pool  string
		unsub bool
	}
	groups := map[key][]qrcpt{}
	infos := map[key]info{}
	var order []key
	q.run.mu.Lock()
	for rows.Next() {
		var r qrcpt
		var in info
		var wait int64
		if err := rows.Scan(&r.ID, &r.MessageID, &r.Rcpt, &r.Domain, &r.Attempts, &r.DelayNotified, &wait, &in.pool, &in.unsub); err != nil {
			continue
		}
		r.Wait = time.Duration(wait) * time.Millisecond
		if q.run.inflight[r.ID] {
			continue
		}
		k := key{r.MessageID, r.Domain}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
			infos[k] = in
		}
		groups[k] = append(groups[k], r)
	}
	q.run.mu.Unlock()
	rows.Close()

	// Pool mail: what each pool's active address may still send today. Once
	// it is used up, the due remote recipients wait for the next window
	// (holdBack); mail to our own domains still goes (it leaves no address).
	room := map[string]int64{}
	roomOf := func(pool string) int64 {
		r, ok := room[pool]
		if ok {
			return r
		}
		r, configured := q.poolRoom(ctx, pool)
		switch {
		case !configured:
			r = 1 << 40 // the attempt records why it cannot go
		case r <= 0:
			if ip, ok := q.activeAddr(ctx, pool); ok {
				if err := q.holdBack(ctx, pool, ip.Host); err != nil && ctx.Err() == nil {
					q.log.Warn("holding back pool mail failed", "pool", pool, "err", err)
				}
			}
		}
		room[pool] = r
		return r
	}

	for _, k := range order {
		g := groups[k]
		in := infos[k]
		size := maxRcptsPerTxn
		if in.unsub {
			size = 1 // a personal unsubscribe link per copy
		}
		hosted := false
		if pooled && roomOf(in.pool) <= 0 {
			if hosted = q.isHostedDomain(ctx, k.domain); !hosted {
				continue
			}
		}
		for len(g) > 0 {
			n := min(len(g), size)
			if pooled && !hosted {
				if room[in.pool] <= 0 {
					break
				}
				n = int(min(int64(n), room[in.pool]))
			}
			batch := g[:n]
			g = g[n:]
			if !q.tryAcquire(k.domain, pooled) {
				break
			}
			if err := q.lease(ctx, batch); err != nil {
				q.release(k.domain, pooled, nil)
				if ctx.Err() == nil {
					q.log.Warn("queue lease failed", "err", err)
				}
				return
			}
			q.run.mu.Lock()
			if q.run.stopping {
				// Shutting down: the lease runs out and the next start retries.
				q.run.mu.Unlock()
				q.release(k.domain, pooled, nil)
				return
			}
			for _, r := range batch {
				q.run.inflight[r.ID] = true
			}
			q.run.wg.Add(1)
			q.run.mu.Unlock()
			if pooled && !hosted {
				room[in.pool] -= int64(n)
			}
			go func(msgID int64, domain string, batch []qrcpt) {
				defer q.run.wg.Done()
				defer q.release(domain, pooled, batch)
				q.attemptGroup(ctx, msgID, domain, batch)
			}(k.msg, k.domain, batch)
		}
	}
}

// isHostedDomain reports whether mail to domain stays on this server.
func (q *Queue) isHostedDomain(ctx context.Context, domain string) bool {
	_, err := q.st.DomainByName(ctx, domain)
	return err == nil
}

// tryAcquire takes a delivery slot: the main budget, or the pool budget
// for pool mail, each with its own per-domain count.
func (q *Queue) tryAcquire(domain string, pooled bool) bool {
	sem, key, per := q.run.global, domain, q.opts.PerDomain
	if pooled {
		sem, key, per = q.run.pool, poolKey(domain), q.opts.PoolPerDomain
	}
	select {
	case sem <- struct{}{}:
	default:
		return false
	}
	q.run.mu.Lock()
	defer q.run.mu.Unlock()
	if q.run.perDomain[key] >= per {
		<-sem
		return false
	}
	q.run.perDomain[key]++
	return true
}

func (q *Queue) release(domain string, pooled bool, batch []qrcpt) {
	sem, key := q.run.global, domain
	if pooled {
		sem, key = q.run.pool, poolKey(domain)
	}
	q.run.mu.Lock()
	q.run.perDomain[key]--
	if q.run.perDomain[key] <= 0 {
		delete(q.run.perDomain, key)
	}
	for _, r := range batch {
		delete(q.run.inflight, r.ID)
	}
	q.run.mu.Unlock()
	<-sem
	if batch != nil {
		q.Wake() // a slot is free
	}
}

// lease pushes next_attempt_at forward while the attempt runs, so a crash
// in the middle only delays the recipients.
func (q *Queue) lease(ctx context.Context, batch []qrcpt) error {
	until := q.now().Add(q.opts.JobTimeout + time.Minute).UnixMilli()
	return q.st.Write(ctx, func(tx *store.Tx) error {
		for _, r := range batch {
			if _, err := tx.ExecContext(ctx, `UPDATE outbound_rcpts SET next_attempt_at = ? WHERE id = ? AND status = 'queued'`, until, r.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

// attemptGroup delivers one message to recipients of one domain and
// records the outcome.
func (q *Queue) attemptGroup(ctx context.Context, msgID int64, domain string, batch []qrcpt) {
	jctx, cancel := context.WithTimeout(ctx, q.opts.JobTimeout)
	defer cancel()
	m, err := q.loadMessage(jctx, msgID)
	if err != nil || m.BlobID == 0 {
		return // deleted by an admin meanwhile
	}
	outcomes := make([]outcome, len(batch))
	var remote []int
	local := map[int]*delivery.Route{}
	for i, r := range batch {
		route, err := q.dl.Resolve(jctx, r.Rcpt)
		switch {
		case errors.Is(err, delivery.ErrNotLocal):
			remote = append(remote, i)
		case errors.Is(err, delivery.ErrNoSuchUser):
			outcomes[i] = permFail("5.1.1", "No such user here")
			outcomes[i].local = true
		case err != nil:
			outcomes[i] = tempFail("4.3.0", "Address lookup failed")
			outcomes[i].local = true
		case store.UTF8LocalPart(r.Rcpt):
			// Our local parts are ASCII (as smtpin answers at RCPT): a
			// UTF-8 one is unknown here, even under a catch-all.
			outcomes[i] = permFail("5.1.1", "No such user here")
			outcomes[i].local = true
		default:
			local[i] = route
		}
	}
	if len(local) > 0 {
		q.deliverLocal(jctx, m, local, outcomes)
	}
	var pool sendpool.IP
	var poolDay string
	if len(remote) > 0 && m.Pool != "" {
		remote, pool, poolDay = q.poolPrepare(jctx, m, remote, outcomes)
	}
	if len(remote) > 0 {
		job := remoteJob{domain: domain, mailFrom: m.MailFrom, size: m.Size + int64(len(m.AddHeaders)) + 1024}
		if m.Pool != "" {
			// From the pool's active address with its own EHLO name, IPv4 only.
			job.src, job.helo, job.ipv4 = net.IP(pool.Addr.AsSlice()), pool.Host, true
		}
		// One transaction for all, or one per recipient when each copy
		// carries its own unsubscribe link. Internationalized recipients
		// get their own: they need SMTPUTF8 (eai.go), and a server without
		// it must not cost the others their copy.
		sets := [][]int{remote}
		if m.Unsub {
			sets = sets[:0]
			for _, i := range remote {
				sets = append(sets, []int{i})
			}
		} else if !store.UTF8LocalPart(m.MailFrom) {
			var plain, intl []int
			for _, i := range remote {
				if store.UTF8LocalPart(batch[i].Rcpt) {
					intl = append(intl, i)
				} else {
					plain = append(plain, i)
				}
			}
			if len(plain) > 0 && len(intl) > 0 {
				sets = [][]int{plain, intl}
			}
		}
		hdrEAI := q.messageEAINeed(jctx, m)
		for _, set := range sets {
			j := job
			j.rcpts = nil
			for _, i := range set {
				j.rcpts = append(j.rcpts, batch[i].Rcpt)
			}
			j.eai = eaiEnvelopeNeed(j.mailFrom, j.rcpts, hdrEAI)
			extra := ""
			if m.Unsub && len(set) == 1 {
				extra = q.unsubHeaders(jctx, m.BillTo, batch[set[0]].Rcpt)
				j.size += int64(len(extra))
			}
			var prepErr error
			j.write, prepErr = q.remoteWriter(jctx, m, extra)
			var res []outcome
			if prepErr != nil {
				res = make([]outcome, len(set))
				for i := range res {
					res[i] = tempFail("4.3.0", "Preparing the message failed")
				}
				q.log.Error("cannot prepare queued message", "queue_id", m.ID, "err", prepErr)
			} else {
				res = q.deliverRemote(jctx, j)
			}
			unreached := 0
			for k, i := range set {
				outcomes[i] = res[k]
				if !res[k].ok && !res[k].perm && res[k].code == 0 {
					unreached++
				}
			}
			if m.Pool != "" {
				// Nothing reached a receiver for these: the cap gets them back.
				q.refund(context.WithoutCancel(jctx), pool.Host, poolDay, unreached)
			}
		}
	}
	// Record even if the attempt was cut short by a timeout or shutdown:
	// some recipients may already be delivered and must not get a copy again.
	rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer rcancel()
	if err := q.record(rctx, m, batch, outcomes); err != nil {
		q.log.Error("recording delivery results failed", "queue_id", m.ID, "err", err)
	}
}

// remoteWriter returns a function streaming the DKIM-signed message. extra
// are header fields for this copy only (a personal unsubscribe link); they
// are signed like the rest.
func (q *Queue) remoteWriter(ctx context.Context, m *qmessage, extra string) (func(io.Writer) error, error) {
	render := func(w io.Writer) error {
		f, err := q.st.OpenBlob(ctx, m.BlobID)
		if err != nil {
			return err
		}
		defer f.Close()
		return writeRendered(w, "", m.AddHeaders+extra, f)
	}
	sig := ""
	if k := q.signingKey(ctx, q.signingDomains(ctx, m)); k != nil {
		var err error
		if sig, err = dkimSign(k, render); err != nil {
			return nil, fmt.Errorf("dkim: %w", err)
		}
		// Ed25519 next to RSA (RFC 8463): each signature covers the message
		// without the other, so receivers check either independently.
		for _, x := range q.extraKeys(ctx, k) {
			s, err := dkimSign(x, render)
			if err != nil {
				q.log.Warn("Ed25519 DKIM signature failed", "domain", x.domain, "selector", x.selector, "err", err)
				continue
			}
			sig = s + sig
		}
	}
	return func(w io.Writer) error {
		if _, err := io.WriteString(w, sig); err != nil {
			return err
		}
		return render(w)
	}, nil
}

// deliverLocal files the message for local recipients through delivery.
func (q *Queue) deliverLocal(ctx context.Context, m *qmessage, routes map[int]*delivery.Route, outcomes []outcome) {
	fail := func(o outcome) {
		for i := range routes {
			outcomes[i] = o
			outcomes[i].local = true
		}
	}
	ret := m.MailFrom
	prefix := "Return-Path: <" + ret + ">\r\n" +
		"Received: by " + q.opts.Hostname + " (Uplance Mail) with LOCAL id " + fmt.Sprint(m.ID) + "; " + q.now().Format(time.RFC1123Z) + "\r\n"
	if m.Kind == submit.KindUser {
		// A user's own mail never passed our MX checks: our verdict on top
		// says so, and outranks any field in the message claiming our
		// authserv-id (readers take the topmost, e.g. dmarcreports).
		prefix += "Authentication-Results: " + q.opts.Hostname + "; none\r\n"
	}
	pr, pw := io.Pipe()
	go func() {
		f, err := q.st.OpenBlob(ctx, m.BlobID)
		if err != nil {
			pw.CloseWithError(err)
			return
		}
		defer f.Close()
		pw.CloseWithError(writeRendered(pw, prefix, m.AddHeaders, f))
	}()
	prep, err := q.st.PrepareMessage(ctx, pr)
	pr.Close()
	if err != nil {
		fail(tempFail("4.3.0", "Preparing local delivery failed"))
		q.log.Error("local delivery: prepare failed", "queue_id", m.ID, "err", err)
		return
	}
	defer prep.Close()
	source := "submission"
	if m.Kind != submit.KindUser {
		source = "outbound-" + string(m.Kind)
	}
	// An authenticated local sender passed CanSendAs, so it is as trustworthy as
	// an SPF pass: forwards of its mail may bounce back to it.
	auth := m.OriginAuth
	if m.Kind == submit.KindUser {
		auth = submit.SenderAuth{SPF: "pass", DMARC: "pass"}
	}
	for i, route := range routes {
		env := delivery.Envelope{MailFrom: m.MailFrom, Routes: []*delivery.Route{route}, Source: source,
			IgnoreQuota: m.Source == "dsn", Auth: auth}
		_, err := q.dl.Deliver(ctx, env, prep)
		var o outcome
		switch {
		case err == nil:
			o = outcome{ok: true, code: 250, status: "2.0.0", text: "Delivered locally"}
		case errors.Is(err, store.ErrQuotaExceeded):
			o = tempFail("4.2.2", "Mailbox full")
		default:
			o = tempFail("4.3.0", "Local delivery failed")
			q.log.Warn("local delivery failed", "queue_id", m.ID, "rcpt", route.Rcpt, "err", err)
		}
		o.local = true
		outcomes[i] = o
	}
}

// backoff returns the delay before attempt number n+1 (n >= 1 failures).
func (q *Queue) backoff(n int) time.Duration {
	d := q.opts.RetryMin
	for i := 1; i < n && d < q.opts.RetryMax; i++ {
		d *= 2
	}
	d = min(d, q.opts.RetryMax)
	jitter := time.Duration(rand.Int64N(int64(d)/5+1)) - d/10 // ±10%
	return d + jitter
}

// record writes the outcomes, schedules retries, queues DSNs and finishes
// the message when nothing is pending.
func (q *Queue) record(ctx context.Context, m *qmessage, batch []qrcpt, outcomes []outcome) error {
	now := q.now()
	// Booking mail on behalf of the user (submit.SourceBooking): bounces
	// count for the account; the visitor's address is masked once done.
	// Request mails (submit.SourceBookingRequest) go to unverified
	// addresses: their bounces count for the booking pages only and the
	// user gets no events for them.
	onBehalf := submit.OnBehalf(m.Kind, m.Source, m.UserID)
	request := onBehalf && m.Source == submit.SourceBookingRequest
	evRcpt := func(r string) string {
		if onBehalf {
			return store.MaskRecipient(r)
		}
		return r
	}
	// Bounces of mail from one of the user's aliases count for the alias
	// (aliasblock.go), not for the account's bounce flag.
	alias := ""
	if m.Kind == submit.KindUser && m.UserID > 0 {
		alias = q.queuedAlias(ctx, m)
	}
	// Permanent bounces of pool mail go on the paying account's
	// suppression list (unsubscribe.go).
	var keys *unsubKeys
	if m.Pool != "" && m.BillTo > 0 {
		keys = q.unsubKeys(ctx)
	}
	var failed, delayed []dsnRcpt
	final := make([]outcome, len(outcomes))
	for i, o := range outcomes {
		r := batch[i]
		final[i] = o
		if !o.until.IsZero() {
			continue // held back by the warm-up cap: no attempt, nothing to report
		}
		// Time held back by the warm-up cap does not count toward giving up
		// or toward the "delayed" notice.
		deadline := m.CreatedAt.Add(q.opts.MaxAge + r.Wait)
		if !o.ok && !o.perm && !now.Before(deadline) {
			o.perm = true
			o.text = "Gave up after " + q.opts.MaxAge.String() + ": " + o.diag()
			o.status, o.code = "4.4.7", 0
			final[i] = o
		}
		d := dsnRcpt{Rcpt: r.Rcpt, Status: o.status, Diag: o.diag(), RemoteMTA: o.remoteMTA, Code: o.code, LastAttempt: now}
		switch {
		case o.ok:
		case o.perm:
			d.Action = "failed"
			failed = append(failed, d)
		case q.opts.DelayNotify > 0 && !r.DelayNotified && m.Kind == submit.KindUser && now.Sub(m.CreatedAt)-r.Wait >= q.opts.DelayNotify:
			d.Action, d.RetryUntil = "delayed", deadline
			delayed = append(delayed, d)
		}
	}
	bounceTo := ""
	if m.MailFrom != "" && m.Source != "dsn" {
		bounceTo = m.MailFrom
	}
	// A failed forward bounces to the original sender only if that sender
	// authenticated at our MX; forged senders would get backscatter carrying
	// attacker-chosen content.
	if bounceTo != "" && m.Kind == submit.KindForward && len(failed) > 0 && !m.OriginAuth.Passed() {
		q.log.Info("forward failed: no DSN to an unauthenticated sender", "queue_id", m.ID, "sender", m.OriginSender,
			"spf", m.OriginAuth.SPF, "dmarc", m.OriginAuth.DMARC)
		bounceTo = ""
	}
	var dsns []*store.Prepared
	defer func() {
		for _, p := range dsns {
			p.Close()
		}
	}()
	if bounceTo != "" {
		for _, set := range [][]dsnRcpt{failed, delayed} {
			if len(set) == 0 {
				continue
			}
			p, err := q.buildDSN(ctx, m, set)
			if err != nil {
				q.log.Error("building DSN failed", "queue_id", m.ID, "err", err)
				continue
			}
			dsns = append(dsns, p)
		}
	}
	if onBehalf {
		// Remote diagnostics often quote the visitor's address: it goes
		// nowhere unmasked (queue, delivery log, events, process log).
		for i := range final {
			final[i].text = maskAddress(final[i].text, batch[i].Rcpt)
		}
	}
	notified := map[string]bool{}
	for _, d := range delayed {
		notified[d.Rcpt] = bounceTo != ""
	}

	var evs []events.Event
	bounces := 0
	err := q.st.Write(ctx, func(tx *store.Tx) error {
		evs, bounces = nil, 0
		finished := 0
		counts := map[string]int{}
		for i, o := range final {
			r := batch[i]
			var res sql.Result
			var err error
			switch {
			case !o.until.IsZero():
				res, err = tx.ExecContext(ctx, `UPDATE outbound_rcpts SET next_attempt_at = ?, wait_ms = wait_ms + ?, last_error = ?
					WHERE id = ? AND status = 'queued'`, o.until.UnixMilli(), max(o.until.Sub(now).Milliseconds(), 0), o.text, r.ID)
			case o.ok || o.perm:
				status := "delivered"
				if o.perm {
					status = "failed"
				}
				res, err = tx.ExecContext(ctx, `UPDATE outbound_rcpts SET status = ?, attempts = attempts + 1, last_attempt_at = ?, last_code = ?,
					last_status = ?, last_error = ?, remote_mta = ?, done_at = ? WHERE id = ? AND status = 'queued'`,
					status, now.UnixMilli(), o.code, o.status, o.diag(), o.remoteMTA, now.UnixMilli(), r.ID)
				if err == nil && onBehalf {
					// Booking visitors: the address is not kept once done
					// (submit.SourceBooking).
					_, err = tx.ExecContext(ctx, `UPDATE outbound_rcpts SET rcpt = ? WHERE id = ?`, store.MaskRecipient(r.Rcpt), r.ID)
				}
			default:
				next := now.Add(q.backoff(r.Attempts + 1))
				if deadline := m.CreatedAt.Add(q.opts.MaxAge + r.Wait); next.After(deadline) {
					next = deadline
				}
				res, err = tx.ExecContext(ctx, `UPDATE outbound_rcpts SET attempts = attempts + 1, next_attempt_at = ?, last_attempt_at = ?,
					last_code = ?, last_status = ?, last_error = ?, remote_mta = ?, delay_notified = delay_notified OR ? WHERE id = ? AND status = 'queued'`,
					next.UnixMilli(), now.UnixMilli(), o.code, o.status, o.diag(), o.remoteMTA, notified[r.Rcpt], r.ID)
			}
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				continue // deleted meanwhile
			}
			switch {
			case !o.until.IsZero():
				counts["held_warmup"]++
			case o.ok && o.local:
				counts["local"]++
				finished++
			case o.ok:
				counts["delivered"]++
				finished++
			case o.perm:
				counts["failed"]++
				finished++
				if (m.Kind == submit.KindUser || onBehalf) && m.UserID > 0 && !o.eai {
					bounces++
				}
				// Pool mail to an address that does not exist (hardBounce):
				// not again from this account for a year. Policy and
				// reputation refusals do not count.
				if keys != nil && hardBounce(o) {
					if _, err := suppress(ctx, tx, m.BillTo, keys.rcptHash(m.BillTo, r.Rcpt), sourceBounce, now); err != nil {
						return err
					}
				}
				if m.UserID > 0 && !request {
					evs = append(evs, events.Event{Type: EventFailed, UserID: m.UserID,
						Data: map[string]any{"queueId": m.ID, "rcpt": evRcpt(r.Rcpt), "status": o.status, "error": o.diag(), "subject": m.Subject}})
				}
			default:
				counts["deferred"]++
				if notified[r.Rcpt] && m.UserID > 0 && !request {
					evs = append(evs, events.Event{Type: EventDelayed, UserID: m.UserID,
						Data: map[string]any{"queueId": m.ID, "rcpt": evRcpt(r.Rcpt), "status": o.status, "error": o.diag(), "subject": m.Subject}})
				}
			}
		}
		for k, n := range counts {
			if err := bumpDaily(ctx, tx, now, k, n); err != nil {
				return err
			}
		}
		if bounces > 0 {
			bucket := bounceBucket(m.UserID)
			switch {
			case request:
				bucket = submit.BookingBounceBucket(m.UserID) // never the account's bounce flag
			case alias != "":
				bucket = aliasBounceBucket(alias)
			}
			if err := tx.RecordRateEvents(ctx, bucket, bounces); err != nil {
				return err
			}
		}
		if finished > 0 {
			if err := q.finish(ctx, tx, m.ID, finished); err != nil {
				return err
			}
		}
		for _, p := range dsns {
			if m.Kind == submit.KindForward {
				// Rate-limit forward DSNs per original sender domain.
				dom := domainOf(m.OriginSender)
				if dom == "" {
					dom = domainOf(bounceTo)
				}
				bucket := forwardDSNBucket(dom)
				if err := q.checkBucket(ctx, tx, bucket, "dsn", q.lim.ForwardDSNPerHour, time.Hour, 1); err != nil {
					var le *submit.LimitError
					if errors.As(err, &le) {
						q.log.Warn("forward DSN dropped: rate limit for sender domain", "queue_id", m.ID, "domain", dom)
						continue
					}
					return err
				}
				if err := tx.RecordRateEvents(ctx, bucket, 1); err != nil {
					return err
				}
			}
			_, err := q.SubmitTx(ctx, tx, submit.Submission{Kind: submit.KindSystem, UserID: m.UserID, MailFrom: "",
				Rcpts: []string{bounceTo}, Message: p, Source: "dsn"})
			var re *submit.RecipientError
			if errors.As(err, &re) {
				q.log.Warn("DSN not sent: bad return path", "queue_id", m.ID, "to", bounceTo)
				continue
			} else if err != nil {
				return fmt.Errorf("queue DSN: %w", err)
			}
			if err := bumpDaily(ctx, tx, now, "dsn", 1); err != nil {
				return err
			}
		}
		for _, e := range evs {
			tx.Emit(e)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i, o := range final {
		lvl := "delivered"
		switch {
		case !o.until.IsZero():
			lvl = "held-warmup"
		case !o.ok:
			lvl = map[bool]string{true: "bounced", false: "deferred"}[o.perm]
		}
		rcpt := batch[i].Rcpt
		if onBehalf {
			rcpt = store.MaskRecipient(rcpt)
		}
		q.log.Info("delivery attempt", "queue_id", m.ID, "rcpt", rcpt, "result", lvl, "local", o.local, "mta", o.remoteMTA, "diag", o.diag())
	}
	switch {
	case bounces == 0, request:
		// Request bounces never flag the account: the booking module
		// pauses the user's booking requests instead (booking.bounce_pause).
	case alias != "":
		q.checkAliasBounceRate(ctx, m.UserID, alias)
	default:
		q.checkBounceRate(ctx, m.UserID)
	}
	return nil
}

// finish decrements the pending count by n and releases the blob when the
// last recipient is done. The subject goes with it (docs/E2EE.md: a keyed
// sender's subject is only kept while the message waits); DSNs and events
// use the row already in memory.
func (q *Queue) finish(ctx context.Context, tx *store.Tx, msgID int64, n int) error {
	if _, err := tx.ExecContext(ctx, `UPDATE outbound_messages SET pending = max(pending - ?, 0) WHERE id = ?`, n, msgID); err != nil {
		return err
	}
	var pending int
	var blob sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT pending, blob_id FROM outbound_messages WHERE id = ?`, msgID).Scan(&pending, &blob); err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	}
	if pending > 0 {
		return nil
	}
	if blob.Valid {
		if err := tx.ReleaseBlob(ctx, blob.Int64); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE outbound_messages SET blob_id = NULL, subject = '', done_at = ? WHERE id = ?`,
		q.now().UnixMilli(), msgID); err != nil {
		return err
	}
	return clearSpamSubject(ctx, tx, msgID)
}

// maintain prunes finished history and settles held mail that waited too
// long (heldexpiry.go).
func (q *Queue) maintain(ctx context.Context) {
	cut := q.now().Add(-q.opts.Retention).UnixMilli()
	err := q.st.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM outbound_messages WHERE pending = 0 AND blob_id IS NULL AND done_at > 0 AND done_at < ?`, cut); err != nil {
			return err
		}
		day := q.now().AddDate(0, 0, -400).UTC().Format("2006-01-02")
		if _, err := tx.ExecContext(ctx, `DELETE FROM outbound_daily WHERE day < ?`, day); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM outbound_mtasts WHERE expires_at < ?`, q.now().UnixMilli()); err != nil {
			return err
		}
		tlsDay := q.now().AddDate(0, 0, -tlsResultsKeepDays).UTC().Format("2006-01-02")
		if _, err := tx.ExecContext(ctx, `DELETE FROM outbound_tls_results WHERE day < ?`, tlsDay); err != nil {
			return err
		}
		if err := q.expireBounceSuppressions(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM outbound_pool_daily WHERE day < ?`, day); err != nil {
			return err
		}
		return q.spamMaintain(ctx, tx)
	})
	if err != nil && ctx.Err() == nil {
		q.log.Warn("outbound maintenance failed", "err", err)
	}
	// Network work (DSNs, rescans): beside the scheduler, not in its way.
	if q.heldBusy.CompareAndSwap(false, true) {
		if !q.run.track() {
			q.heldBusy.Store(false)
			return
		}
		go func() {
			defer q.run.wg.Done()
			defer q.heldBusy.Store(false)
			q.maintainHeld(ctx)
		}()
	}
}

// signingKey picks the DKIM key: the exact sender domains first, then the
// server's own hostname and its parents (e.g. uplance.cloud for
// mail.uplance.cloud).
func (q *Queue) signingKey(ctx context.Context, exact []string) *signingKey {
	for _, d := range exact {
		if k := q.keyForDomain(ctx, d); k != nil {
			return k
		}
	}
	return q.signingKeyFor(ctx, strings.ToLower(q.opts.Hostname))
}
