package outbound

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/config"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// limitOptions are the abuse limits that apply to every submission kind,
// read from UPLANCEMAIL_OUTBOUND_* (kept apart from Options in config.go).
type limitOptions struct {
	ForwardPerDay        int64 // forwarded recipients per billed user and 24 h; -1 = unlimited
	ForwardGlobalPerHour int64 // forwarded recipients per hour for the whole server; -1 = unlimited
	QueueBytesPerUser    int64 // bytes a billed user may have waiting in the queue; -1 = unlimited
	ForwardDSNPerHour    int64 // failure DSNs for forwards per original sender domain and hour
}

func defaultLimitOptions() limitOptions {
	return limitOptions{ForwardPerDay: 1000, ForwardGlobalPerHour: 10000, QueueBytesPerUser: 500 << 20, ForwardDSNPerHour: 20}
}

func loadLimitOptions(cfg *config.Config) (limitOptions, error) {
	o := defaultLimitOptions()
	var errs []string
	for _, v := range []struct {
		name string
		p    *int64
	}{{"FORWARD_PER_DAY", &o.ForwardPerDay}, {"FORWARD_GLOBAL_PER_HOUR", &o.ForwardGlobalPerHour},
		{"QUEUE_BYTES_PER_USER", &o.QueueBytesPerUser}, {"FORWARD_DSN_PER_HOUR", &o.ForwardDSNPerHour}} {
		s := strings.TrimSpace(cfg.Getenv("UPLANCEMAIL_OUTBOUND_" + v.name))
		if s == "" {
			continue
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < -1 {
			errs = append(errs, fmt.Sprintf("UPLANCEMAIL_OUTBOUND_%s: want an integer >= 0 (-1 = unlimited)", v.name))
			continue
		}
		*v.p = n
	}
	if len(errs) > 0 {
		return o, fmt.Errorf("outbound: %s", strings.Join(errs, "; "))
	}
	return o, nil
}

const (
	forwardGlobalBucket = "outbound:forward:all"
)

func forwardBucket(userID int64) string { return fmt.Sprintf("outbound:forward:%d", userID) }
func forwardDSNBucket(domain string) string {
	return "outbound:fwddsn:" + strings.ToLower(domain)
}

// billingUser returns who pays for a user's mail: the owner of the user's
// primary domain when that is a user-owned domain (so mailboxes on a custom
// domain share their owner's limits), else the user.
func billingUser(ctx context.Context, db queryRower, userID int64) (int64, error) {
	if userID <= 0 {
		return 0, nil
	}
	var kind string
	var owner int64
	err := db.QueryRowContext(ctx, `SELECT d.kind, COALESCE(d.owner_user_id, 0) FROM users u
		JOIN domains d ON d.name = lower(substr(u.email, instr(u.email, '@') + 1)) WHERE u.id = ?`, userID).Scan(&kind, &owner)
	if err == sql.ErrNoRows {
		return userID, nil
	} else if err != nil {
		return 0, err
	}
	if kind == store.DomainUser && owner > 0 {
		return owner, nil
	}
	return userID, nil
}

// forwardOwner returns the billing user of a local forwarding address: the
// mailbox's user, or for aliases and catch-alls the domain owner (the
// alias's user on platform domains). 0 = nobody.
func forwardOwner(ctx context.Context, tx *store.Tx, addr string) (int64, error) {
	i := strings.LastIndexByte(addr, '@')
	if i <= 0 {
		return 0, nil
	}
	local, dom := strings.ToLower(addr[:i]), strings.ToLower(addr[i+1:])
	if j := strings.IndexByte(local, '+'); j > 0 {
		local = local[:j]
	}
	var domID, owner int64
	var dkind string
	err := tx.QueryRowContext(ctx, `SELECT id, kind, COALESCE(owner_user_id, 0) FROM domains WHERE name = ?`, dom).Scan(&domID, &dkind, &owner)
	if err == sql.ErrNoRows {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	var akind string
	var uid int64
	err = tx.QueryRowContext(ctx, `SELECT kind, COALESCE(user_id, 0) FROM addresses WHERE domain_id = ? AND local_part IN (?, '*')
		ORDER BY local_part = '*' LIMIT 1`, domID, local).Scan(&akind, &uid)
	if err != nil && err != sql.ErrNoRows {
		return 0, err
	}
	switch {
	case akind == "mailbox" && uid > 0:
		return billingUser(ctx, tx, uid)
	case dkind == store.DomainUser && owner > 0:
		return owner, nil
	case uid > 0:
		return billingUser(ctx, tx, uid)
	}
	return 0, nil
}

// checkSendLimits enforces the billed user's hour/day send limits for n
// recipients (bucket "outbound:user:<billTo>"). It does not record.
func (q *Queue) checkSendLimits(ctx context.Context, tx *store.Tx, billTo int64, n int64) error {
	lim, err := q.st.UserLimits(ctx, billTo)
	if err != nil {
		return err
	}
	bucket := sendBucket(billTo)
	for _, w := range []struct {
		name   string
		max    int64
		window time.Duration
	}{{"hour", lim.SendPerHour, time.Hour}, {"day", lim.SendPerDay, 24 * time.Hour}} {
		if w.max == store.Unlimited {
			continue
		}
		if err := q.checkBucket(ctx, tx, bucket, w.name, w.max, w.window, n); err != nil {
			return err
		}
	}
	return nil
}

// checkPoolSendLimits enforces the paying account's pool limits
// (store.PoolLimits: its own pool overrides, else the normal limits) for n
// recipients of pool mail, in the bucket "outbound:pool:<billTo>".
func (q *Queue) checkPoolSendLimits(ctx context.Context, tx *store.Tx, billTo int64, n int64) error {
	lim, err := q.st.PoolLimits(ctx, billTo)
	if err != nil {
		return err
	}
	for _, w := range []struct {
		name   string
		max    int64
		window time.Duration
	}{{"hour", lim.SendPerHour, time.Hour}, {"day", lim.SendPerDay, 24 * time.Hour}} {
		if w.max == store.Unlimited {
			continue
		}
		if err := q.checkBucket(ctx, tx, poolSendBucket(billTo), w.name, w.max, w.window, n); err != nil {
			return err
		}
	}
	return nil
}

// checkBucket returns a *LimitError when n more events would exceed max
// within window. max < 0 = unlimited.
func (q *Queue) checkBucket(ctx context.Context, tx *store.Tx, bucket, name string, max int64, window time.Duration, n int64) error {
	if max < 0 {
		return nil
	}
	used, err := tx.CountRateEvents(ctx, bucket, q.now().Add(-window))
	if err != nil {
		return err
	}
	if int64(used)+n > max {
		retry := window
		if n > max {
			retry = 0 // this message alone exceeds the limit
		}
		return &submit.LimitError{Limit: name, Max: max, RetryAfter: retry}
	}
	return nil
}

// meterForward charges n forwarded recipients to billTo: its send limits,
// the per-user daily forward cap and the global hourly forward cap.
func (q *Queue) meterForward(ctx context.Context, tx *store.Tx, billTo int64, n int64) error {
	if err := q.checkBucket(ctx, tx, forwardGlobalBucket, "forward-hour", q.lim.ForwardGlobalPerHour, time.Hour, n); err != nil {
		return err
	}
	if billTo > 0 {
		if err := q.checkBucket(ctx, tx, forwardBucket(billTo), "forward-day", q.lim.ForwardPerDay, 24*time.Hour, n); err != nil {
			return err
		}
		if err := q.checkSendLimits(ctx, tx, billTo, n); err != nil {
			return err
		}
		if err := tx.RecordRateEvents(ctx, forwardBucket(billTo), int(n)); err != nil {
			return err
		}
		if err := tx.RecordRateEvents(ctx, sendBucket(billTo), int(n)); err != nil {
			return err
		}
	}
	return tx.RecordRateEvents(ctx, forwardGlobalBucket, int(n))
}

// checkQueueBytes refuses a message that would push billTo's queued bytes
// (each queued message counted once) over the cap.
func (q *Queue) checkQueueBytes(ctx context.Context, tx *store.Tx, billTo, size int64) error {
	if billTo <= 0 || q.lim.QueueBytesPerUser < 0 {
		return nil
	}
	var queued int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(size), 0) FROM outbound_messages WHERE bill_to = ? AND blob_id IS NOT NULL`,
		billTo).Scan(&queued); err != nil {
		return err
	}
	if queued+size > q.lim.QueueBytesPerUser {
		retry := time.Hour
		if size > q.lim.QueueBytesPerUser {
			retry = 0
		}
		return &submit.LimitError{Limit: "queue-bytes", Max: q.lim.QueueBytesPerUser, RetryAfter: retry}
	}
	return nil
}

// isOwnDomain reports whether d is our hostname (or one of its parents) or
// a platform domain, i.e. not a tenant's domain.
func (q *Queue) isOwnDomain(ctx context.Context, d string) bool {
	d = strings.ToLower(d)
	host := strings.ToLower(q.opts.Hostname)
	if d == "" {
		return false
	}
	if d == host || strings.HasSuffix(host, "."+d) {
		return true
	}
	dom, err := q.st.DomainByName(ctx, d)
	return err == nil && dom.Kind == store.DomainPlatform
}

// signingDomains picks the domains whose DKIM key may sign m. Only KindUser
// mail (whose From passed CanSendAs) and system mail from our own domains
// are signed for the header From; forwards and other system mail are signed
// for the forwarding domain only (never for a tenant domain someone forged).
func (q *Queue) signingDomains(ctx context.Context, m *qmessage) []string {
	var out []string
	add := func(a string) {
		if d := domainOf(a); d != "" {
			out = append(out, d)
		}
	}
	switch m.Kind {
	case submit.KindUser:
		add(m.HeaderFrom)
		add(m.MailFrom)
		return out
	case submit.KindSystem:
		if d := domainOf(m.HeaderFrom); d != "" && q.isOwnDomain(ctx, d) {
			return []string{d}
		}
	}
	add(m.ForwardedFor)
	if isSRS(m.MailFrom) {
		add(m.MailFrom)
	}
	return out
}
