package outbound

// Sending pools (docs/BULK.md). A pool is a named set of extra IPv4
// addresses (UPLANCEMAIL_OUTBOUND_POOLS, package sendpool) that carries the
// mail of selected bulk customers, so their volume never touches the
// reputation of the main address that carries everybody's private mail.
//
//   - Which mail: KindUser mail of an account with a pool (the sender's own
//     setting, else the paying account's: the owner of a customer domain
//     covers its mailboxes; store.SendPolicy) whose every sender domain
//     (envelope, From, Sender) is a verified domain of a customer's own.
//     Platform domains and our host name always leave through the main
//     address with the normal limits. Decided once, at submission
//     (outbound_messages.pool); forwards, DSNs and system mail never use a pool.
//   - One active address per pool (the first, or the one an admin switched
//     to after a block listing); the others are reserve. No round robin:
//     one sender's volume spread over many addresses is a snowshoe signal.
//   - Warm-up per address: the daily cap starts at WarmupStart recipients on
//     its first sending day and grows by WarmupFactor per sending day up to
//     WarmupTarget. Over the cap the recipients wait for the next UTC day
//     (next_attempt_at, wait_ms): never an attempt, never a bounce.
//   - Own concurrency (PoolWorkers, PoolPerDomain) and its own queue scan,
//     so a big send never delays private mail.
//   - Pool mail is sent over IPv4 only, from the address with its own EHLO
//     name (its PTR), and carries a one-click unsubscribe link when the
//     sender did not add one (unsubscribe.go).

import (
	"context"
	"database/sql"
	"errors"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/outbound/sendpool"
	"uplancemail/internal/store"
)

// EventSuppressed goes to the sender when recipients of a pool submission
// were skipped because they unsubscribed or bounced before.
const EventSuppressed events.Type = "outbound.suppressed"

// warmupCap is the daily cap of a pool address on its warm-up day d (0 =
// its first sending day).
func (o Options) warmupCap(day int) int64 {
	c := float64(o.WarmupStart)
	for i := 0; i < day; i++ {
		c *= o.WarmupFactor
		if c >= float64(o.WarmupTarget) {
			return o.WarmupTarget
		}
	}
	return min(int64(c), o.WarmupTarget)
}

func utcDay(t time.Time) string { return t.UTC().Format("2006-01-02") }

// nextWindow is when pool mail held back by today's cap may go: the next
// UTC day, spread over its first quarter of an hour.
func nextWindow(now time.Time) time.Time {
	y, m, d := now.UTC().Date()
	return time.Date(y, m, d+1, 0, 0, 0, 0, time.UTC).Add(time.Duration(rand.Int64N(int64(15 * time.Minute))))
}

func (q *Queue) pool(name string) (*sendpool.Pool, bool) { return sendpool.Find(q.opts.Pools, name) }

// activeAddr returns the address pool name sends from: the one an admin
// made active, else the first. ok is false for a pool that is not
// configured (its mail waits: it never falls back to the main address).
func (q *Queue) activeAddr(ctx context.Context, name string) (sendpool.IP, bool) {
	p, ok := q.pool(name)
	if !ok || len(p.IPs) == 0 {
		return sendpool.IP{}, false
	}
	var host string
	if err := q.st.Reader().QueryRowContext(ctx, `SELECT host FROM outbound_pool_active WHERE pool = ?`, name).Scan(&host); err == nil {
		if ip, ok := p.Host(host); ok {
			return ip, true
		}
	}
	return p.IPs[0], true
}

// warmup is the state of one pool address.
type warmup struct {
	Day   int    // earlier UTC days with sends: today's warm-up day
	First string // first sending day; "" = never sent
	Sent  int64  // recipients today
	Cap   int64  // today's cap
}

// warmupDB is what warmupOf reads through (*sql.DB, *store.Tx).
type warmupDB interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// warmupGap is how long an address may go without sending before its
// warm-up starts over: receivers forget a sender's reputation, and a cap
// earned months ago must not let a dormant address send at full volume.
const warmupGap = 30 * 24 * time.Hour

// warmupOf computes the state of a pool address. A past day counts as a
// warm-up day only if the address sent at least half of that day's cap:
// trickling a few messages a day must not ramp the cap up without the
// volume receivers learn from. After a gap of more than warmupGap without
// sends the warm-up starts again from day 0.
func (q *Queue) warmupOf(ctx context.Context, db warmupDB, host string, now time.Time) (warmup, error) {
	today := utcDay(now)
	var w warmup
	rows, err := db.QueryContext(ctx, `SELECT day, sent FROM outbound_pool_daily WHERE host = ? AND day < ? AND sent > 0 ORDER BY day`, host, today)
	if err != nil {
		return w, err
	}
	var last time.Time // the previous sending day
	for rows.Next() {
		var day string
		var sent int64
		if err := rows.Scan(&day, &sent); err != nil {
			rows.Close()
			return w, err
		}
		d, err := time.Parse("2006-01-02", day)
		if err != nil {
			continue
		}
		if w.First == "" || d.Sub(last) > warmupGap {
			w.First, w.Day = day, 0
		}
		last = d
		if 2*sent >= q.opts.warmupCap(w.Day) {
			w.Day++
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return w, err
	}
	if t, _ := time.Parse("2006-01-02", today); w.First != "" && t.Sub(last) > warmupGap {
		w.First, w.Day = "", 0 // dormant: today starts a new warm-up
	}
	err = db.QueryRowContext(ctx, `SELECT COALESCE(sum(sent), 0) FROM outbound_pool_daily WHERE host = ? AND day = ?`, host, today).Scan(&w.Sent)
	if err != nil {
		return w, err
	}
	if w.First == "" && w.Sent > 0 {
		w.First = today
	}
	w.Cap = q.opts.warmupCap(w.Day)
	return w, nil
}

// reserve takes up to n recipients from today's cap of host and reports
// how many may be sent now (and the day they were counted on).
func (q *Queue) reserve(ctx context.Context, host string, n int) (allowed int, day string, err error) {
	if n <= 0 {
		return 0, "", nil
	}
	err = q.st.Write(ctx, func(tx *store.Tx) error {
		now := q.now()
		w, err := q.warmupOf(ctx, tx, host, now)
		if err != nil {
			return err
		}
		allowed, day = int(max(0, min(int64(n), w.Cap-w.Sent))), utcDay(now)
		if allowed == 0 {
			return nil
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO outbound_pool_daily (host, day, sent) VALUES (?, ?, ?)
			ON CONFLICT (host, day) DO UPDATE SET sent = sent + excluded.sent`, host, day, allowed)
		return err
	})
	return allowed, day, err
}

// refund gives back n reserved recipients that never reached a receiver
// (no connection, no greeting): receivers count what they see, and so does
// the cap.
func (q *Queue) refund(ctx context.Context, host, day string, n int) {
	if n <= 0 || day == "" {
		return
	}
	err := q.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE outbound_pool_daily SET sent = max(sent - ?, 0) WHERE host = ? AND day = ?`, n, host, day)
		return err
	})
	if err != nil && ctx.Err() == nil {
		q.log.Warn("pool warm-up refund failed", "host", host, "err", err)
	}
}

// poolRoom is what the active address of pool may still send today; ok is
// false when the pool is not configured.
func (q *Queue) poolRoom(ctx context.Context, name string) (room int64, ok bool) {
	ip, ok := q.activeAddr(ctx, name)
	if !ok {
		return 0, false
	}
	w, err := q.warmupOf(ctx, q.st.Reader(), ip.Host, q.now())
	if err != nil {
		return 1, true // let the attempt decide (reserve is the real check)
	}
	return w.Cap - w.Sent, true
}

// holdBack moves the due remote recipients of pool's messages to the next
// window once today's cap is used up, in one statement and without
// counting an attempt; the wait extends their give-up deadline (wait_ms).
func (q *Queue) holdBack(ctx context.Context, pool string, host string) error {
	now := q.now()
	until := nextWindow(now)
	return q.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE outbound_rcpts SET next_attempt_at = ?1, wait_ms = wait_ms + ?2, last_error = ?3
			WHERE status = 'queued' AND next_attempt_at <= ?4
			AND message_id IN (SELECT id FROM outbound_messages WHERE pool = ?5 AND hold = '')
			AND domain NOT IN (SELECT name FROM domains)`,
			until.UnixMilli(), until.Sub(now).Milliseconds(), warmupWaitText(host), now.UnixMilli(), pool)
		return err
	})
}

// poolPrepare readies the remote recipients (indexes into outcomes) of a
// pool message: the pool's active address and today's warm-up allowance.
// It returns the recipients that may be attempted now; the others get
// their outcome here: held back to the next window (over the cap) or a
// temporary failure (pool not configured, which never falls back to the
// main address).
func (q *Queue) poolPrepare(ctx context.Context, m *qmessage, remote []int, outcomes []outcome) ([]int, sendpool.IP, string) {
	ip, ok := q.activeAddr(ctx, m.Pool)
	if !ok {
		for _, i := range remote {
			outcomes[i] = tempFail("4.3.5", "Sending pool %q is not configured on this server", m.Pool)
		}
		return nil, ip, ""
	}
	allowed, day, err := q.reserve(ctx, ip.Host, len(remote))
	if err != nil {
		q.log.Warn("pool warm-up reservation failed", "pool", m.Pool, "host", ip.Host, "err", err)
		for _, i := range remote {
			outcomes[i] = tempFail("4.3.0", "Sending pool temporarily unavailable")
		}
		return nil, ip, ""
	}
	until := nextWindow(q.now())
	for _, i := range remote[allowed:] {
		outcomes[i] = outcome{status: "4.7.0", text: warmupWaitText(ip.Host), until: until}
	}
	return remote[:allowed], ip, day
}

func warmupWaitText(host string) string {
	return "Waiting for the next day: the daily warm-up limit of " + host + " is reached (not a failure)"
}

// sendPolicy is the pool and trusted flag that apply to mail of userID paid
// by billTo: the sender's own pool setting, else the paying account's (its
// own or its tier's); trusted when either account is.
func (q *Queue) sendPolicy(ctx context.Context, userID, billTo int64) (pool string, trusted bool, err error) {
	own, err := q.st.SendPolicy(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return "", false, nil
	} else if err != nil {
		return "", false, err
	}
	pool, trusted = own.Pool, own.Trusted
	if billTo > 0 && billTo != userID {
		payer, err := q.st.SendPolicy(ctx, billTo)
		switch {
		case err == nil:
			if own.UserPool == nil {
				pool = payer.Pool
			}
			trusted = trusted || payer.Trusted
		case !errors.Is(err, store.ErrNotFound):
			return "", false, err
		}
	}
	return pool, trusted, nil
}

// trustedPoolMail reports whether the outbound spam scan treats mail of
// userID that leaves through pool as from a trusted sender (no bulk,
// campaign or new-account scores). Only pool mail: the same account's
// other mail (platform addresses, personal mail, its hide-my-email aliases)
// goes through the main address and is scored like everybody's.
func (q *Queue) trustedPoolMail(ctx context.Context, userID int64, pool string) bool {
	if pool == "" {
		return false
	}
	billTo, err := billingUser(ctx, q.st.Reader(), userID)
	if err != nil {
		return false
	}
	_, trusted, err := q.sendPolicy(ctx, userID, billTo)
	return err == nil && trusted
}

// isBulk reports whether a message is bulk mail the sender marked as such
// (List-Unsubscribe, List-Id, Precedence: bulk/list/junk) or that goes to
// at least PoolBulkRcpts recipients. Only bulk mail uses a pool: a
// customer's personal mail (a reply from support@ on its own domain) keeps
// the main address and never gets an unsubscribe link of ours.
func (q *Queue) isBulk(msg *store.Prepared, nrcpts int) (bool, error) {
	if q.opts.PoolBulkRcpts > 0 && nrcpts >= q.opts.PoolBulkRcpts {
		return true, nil
	}
	if msg == nil {
		return false, nil
	}
	h, err := readHeader(msg)
	if err != nil {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(h.Get("Precedence"))) {
	case "bulk", "list", "junk":
		return true, nil
	}
	return h.Has("List-Unsubscribe") || h.Has("List-Id"), nil
}

// suppressionApplies reports whether the paying account's suppression list
// (unsubscribe.go) applies to KindUser mail that does not leave through a
// pool: it does for any bulk mail (isBulk) of an account with a pool, so
// the same newsletter sent from an address outside the pool (the main
// address, a platform domain) still skips those who unsubscribed. Personal
// and transactional mail is left alone, as is every account without a
// pool (the list is empty for them: only pool mail fills it).
func (q *Queue) suppressionApplies(ctx context.Context, userID, billTo int64, msg *store.Prepared, nrcpts int) (bool, error) {
	if billTo <= 0 {
		return false, nil
	}
	pool, _, err := q.sendPolicy(ctx, userID, billTo)
	if err != nil || pool == "" {
		return false, err
	}
	return q.isBulk(msg, nrcpts)
}

// choosePool decides at submission whether KindUser mail leaves through a
// sending pool: the account has one; every sender domain (envelope, From,
// Sender) is a verified domain owned by the paying account (never a
// platform domain, our host name, or a domain the sender only
// administers); and the message is bulk mail (isBulk).
func (q *Queue) choosePool(ctx context.Context, userID, billTo int64, mailFrom string, meta *mailmsg.Meta, msg *store.Prepared, nrcpts int) (string, error) {
	pool, _, err := q.sendPolicy(ctx, userID, billTo)
	if err != nil || pool == "" || billTo <= 0 {
		return "", err
	}
	if bulk, err := q.isBulk(msg, nrcpts); err != nil || !bulk {
		return "", err
	}
	senders := []string{mailFrom}
	for _, a := range meta.From {
		senders = append(senders, a.Email)
	}
	for _, a := range meta.Sender {
		senders = append(senders, a.Email)
	}
	for _, a := range senders {
		d, err := store.NormalizeDomain(domainOf(a))
		if err != nil || d == "" || q.isOwnDomain(ctx, d) {
			return "", nil
		}
		dom, err := q.st.DomainByName(ctx, d)
		if errors.Is(err, store.ErrNotFound) {
			return "", nil
		} else if err != nil {
			return "", err
		}
		if dom.Kind != store.DomainUser || !dom.Verified() || dom.OwnerUserID != billTo {
			return "", nil
		}
	}
	if _, ok := q.pool(pool); !ok {
		q.log.Warn("sending pool assigned but not configured: its mail waits in the queue", "pool", pool, "user", billTo)
	}
	return pool, nil
}

// ---------------------------------------------------------------- admin API

// PoolAddrDTO is one address of a pool on the admin page.
type PoolAddrDTO struct {
	IP        string `json:"ip"`
	Host      string `json:"host"`
	Active    bool   `json:"active"`
	WarmupDay int    `json:"warmupDay"` // earlier days with sends (0 = first day or never used)
	FirstDay  string `json:"firstDay"`  // "" = never used
	Today     int64  `json:"today"`     // recipients sent today (UTC)
	Cap       int64  `json:"cap"`       // today's cap
	AtTarget  bool   `json:"atTarget"`  // warmed up: the cap is the target
}

// PoolDTO is a configured pool.
type PoolDTO struct {
	Name   string        `json:"name"`
	Addrs  []PoolAddrDTO `json:"addrs"`
	Users  int64         `json:"users"`  // accounts whose own setting is this pool
	Tiers  []string      `json:"tiers"`  // tiers whose users get it
	Queued int64         `json:"queued"` // recipients of pool mail still queued
}

// PoolsDTO answers GET /api/admin/outbound/pools.
type PoolsDTO struct {
	Pools  []PoolDTO `json:"pools"`
	Warmup struct {
		Start  int64   `json:"start"`
		Factor float64 `json:"factor"`
		Target int64   `json:"target"`
	} `json:"warmup"`
	SPFInclude string `json:"spfInclude"` // what customer domains publish (domains.SPFInclude)
}

func (q *Queue) poolRoutes(api *httpapi.Server) {
	// Sending pools are platform operations: administrators.
	api.Admin("GET /api/admin/outbound/pools", q.handlePools)
	api.Admin("PUT /api/admin/outbound/pools/{name}/active", q.handlePoolActive)
}

func (q *Queue) handlePools(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	out := PoolsDTO{Pools: []PoolDTO{}, SPFInclude: q.spfInclude}
	out.Warmup.Start, out.Warmup.Factor, out.Warmup.Target = q.opts.WarmupStart, q.opts.WarmupFactor, q.opts.WarmupTarget
	now := q.now()
	db := q.st.Reader()
	for _, p := range q.opts.Pools {
		active, _ := q.activeAddr(ctx, p.Name)
		d := PoolDTO{Name: p.Name, Addrs: []PoolAddrDTO{}, Tiers: []string{}}
		for _, ip := range p.IPs {
			wu, err := q.warmupOf(ctx, db, ip.Host, now)
			if err != nil {
				return err
			}
			d.Addrs = append(d.Addrs, PoolAddrDTO{IP: ip.Addr.String(), Host: ip.Host, Active: ip.Host == active.Host,
				WarmupDay: wu.Day, FirstDay: wu.First, Today: wu.Sent, Cap: wu.Cap, AtTarget: wu.Cap >= q.opts.WarmupTarget})
		}
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE send_pool = ?`, p.Name).Scan(&d.Users); err != nil {
			return err
		}
		rows, err := db.QueryContext(ctx, `SELECT name FROM tiers WHERE send_pool = ? ORDER BY id`, p.Name)
		if err != nil {
			return err
		}
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				rows.Close()
				return err
			}
			d.Tiers = append(d.Tiers, n)
		}
		rows.Close()
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM outbound_rcpts r JOIN outbound_messages m ON m.id = r.message_id
			WHERE r.status = 'queued' AND m.pool = ?`, p.Name).Scan(&d.Queued); err != nil {
			return err
		}
		out.Pools = append(out.Pools, d)
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

// PUT /api/admin/outbound/pools/{name}/active {host}: switch the address a
// pool sends from (e.g. after a block listing). The new address starts its
// own warm-up if it never sent.
func (q *Queue) handlePoolActive(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	name := r.PathValue("name")
	p, ok := q.pool(name)
	if !ok {
		return httpapi.ErrNotFound
	}
	var in struct {
		Host string `json:"host"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	ip, ok := p.Host(strings.ToLower(strings.TrimSpace(in.Host)))
	if !ok {
		return httpapi.Invalid(map[string]string{"host": "Not an address of this pool."})
	}
	prev, _ := q.activeAddr(ctx, name)
	me := httpapi.UserFrom(ctx)
	err := q.st.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO outbound_pool_active (pool, host, changed_at, changed_by) VALUES (?, ?, ?, ?)
			ON CONFLICT (pool) DO UPDATE SET host = excluded.host, changed_at = excluded.changed_at, changed_by = excluded.changed_by`,
			name, ip.Host, q.now().UnixMilli(), me.ID); err != nil {
			return err
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: me.ID, Actor: "web", Action: "outbound.pool.switch", Target: name,
			Detail: map[string]any{"host": ip.Host, "previous": prev.Host}})
	})
	if err != nil {
		return err
	}
	q.log.Info("sending pool switched", "pool", name, "host", ip.Host, "previous", prev.Host)
	return q.handlePools(w, r)
}
