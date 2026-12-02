package outbound

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/config"
	"uplancemail/internal/outbound/sendpool"
)

// Options are the module's settings, read from UPLANCEMAIL_OUTBOUND_*.
type Options struct {
	Hostname string // EHLO name, Reporting-MTA, Message-ID right-hand side

	Port        int           // remote SMTP port (25); tests point it elsewhere
	IPMode      string        // "prefer-ipv4" (default), "prefer-ipv6", "ipv4", "ipv6"
	SourceIP    net.IP        // optional local address for outgoing connections
	Workers     int           // global concurrent deliveries
	PerDomain   int           // concurrent deliveries per destination domain
	MaxMX       int           // MX hosts tried per attempt
	DialTimeout time.Duration // TCP connect
	CmdTimeout  time.Duration // per SMTP command
	DataTimeout time.Duration // waiting for the reply after the final dot
	JobTimeout  time.Duration // whole delivery attempt (lease length)

	Poll               time.Duration // how often the queue is scanned for due recipients
	RetryMin           time.Duration // first retry delay
	RetryMax           time.Duration // backoff cap
	MaxAge             time.Duration // give up (and bounce) after this long
	DelayNotify        time.Duration // send a "delayed" DSN after this long; 0 = never
	Retention          time.Duration // keep finished queue rows this long
	MTASTS             bool          // honour MTA-STS policies (RFC 8461)
	DANE               bool          // honour DNSSEC-validated TLSA records (RFC 7672, dane.go)
	DNSServer          string        // validating resolver for DANE; "" = /etc/resolv.conf
	SubmissionMaxRcpts int           // hard cap of recipients per SMTP transaction

	// Connection caps per submission listener, applied before any SMTP work:
	// per client (IPv4 address / IPv6 /64) and in total; and the time a
	// client has from connect to a successful AUTH.
	SubmissionMaxConnPerIP, SubmissionMaxConn int
	SubmissionGreetingTimeout                 time.Duration

	BounceMin   int     // minimum bounces in 24 h before the rate is judged
	BounceRate  float64 // flag users whose 24 h bounce ratio exceeds this
	HoldFlagged bool    // refuse KindUser submissions from flagged users (default true)

	// Sending pools (pools.go, docs/BULK.md): extra IPv4 addresses for bulk
	// customers, with a concurrency budget of their own so a big send never
	// takes the slots of the main address's mail.
	Pools         []sendpool.Pool
	PoolWorkers   int     // concurrent pool deliveries (all pools together)
	PoolPerDomain int     // concurrent pool deliveries per destination domain
	WarmupStart   int64   // recipients per pool address on its first sending day
	WarmupFactor  float64 // growth per sending day
	WarmupTarget  int64   // the daily cap stops growing here
	UnsubSecret   string  // key of the one-click unsubscribe links; "" = generated, kept in the settings
	UnsubRotate   bool    // accept a changed unsubscribe key once (unsubscribe.go, ensureUnsubSecret)
	PoolBulkRcpts int     // recipients from which unmarked mail counts as bulk (isBulk); 0 = only marked mail
}

func loadOptions(cfg *config.Config) (Options, error) {
	o := Options{
		Hostname: cfg.Hostname, Port: 25, IPMode: "prefer-ipv4", Workers: 20, PerDomain: 3, MaxMX: 5,
		DialTimeout: 30 * time.Second, CmdTimeout: 5 * time.Minute, DataTimeout: 10 * time.Minute, JobTimeout: 30 * time.Minute,
		Poll: 15 * time.Second, RetryMin: 5 * time.Minute, RetryMax: 4 * time.Hour, MaxAge: 5 * 24 * time.Hour,
		DelayNotify: 4 * time.Hour, Retention: 30 * 24 * time.Hour, MTASTS: true, DANE: true, SubmissionMaxRcpts: 500,
		BounceMin: 10, BounceRate: 0.10,
		// Holding flagged (bouncing) senders protects the server's reputation;
		// set UPLANCEMAIL_OUTBOUND_HOLD_FLAGGED=false to only flag them.
		HoldFlagged:            true,
		SubmissionMaxConnPerIP: 20, SubmissionMaxConn: 1000, SubmissionGreetingTimeout: time.Minute,
		PoolWorkers: 5, PoolPerDomain: 2, WarmupStart: 200, WarmupFactor: 1.5, WarmupTarget: 20000, PoolBulkRcpts: 20,
	}
	get := func(name string) string { return strings.TrimSpace(cfg.Getenv("UPLANCEMAIL_OUTBOUND_" + name)) }
	var errs []string
	intVar := func(name string, p *int, min int) {
		if v := get(name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < min {
				errs = append(errs, fmt.Sprintf("UPLANCEMAIL_OUTBOUND_%s: want an integer >= %d", name, min))
				return
			}
			*p = n
		}
	}
	durVar := func(name string, p *time.Duration, allowZero bool) {
		if v := get(name); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d < 0 || (d == 0 && !allowZero) {
				errs = append(errs, fmt.Sprintf("UPLANCEMAIL_OUTBOUND_%s: want a positive duration like 5m", name))
				return
			}
			*p = d
		}
	}
	boolVar := func(name string, p *bool) {
		if v := get(name); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				errs = append(errs, fmt.Sprintf("UPLANCEMAIL_OUTBOUND_%s: want true or false", name))
				return
			}
			*p = b
		}
	}
	if v := get("HOSTNAME"); v != "" {
		o.Hostname = v
	}
	intVar("PORT", &o.Port, 1)
	intVar("WORKERS", &o.Workers, 1)
	intVar("PER_DOMAIN", &o.PerDomain, 1)
	intVar("MAX_MX", &o.MaxMX, 1)
	intVar("SUBMISSION_MAX_RCPTS", &o.SubmissionMaxRcpts, 1)
	intVar("SUBMISSION_MAX_CONN_PER_IP", &o.SubmissionMaxConnPerIP, 1)
	intVar("SUBMISSION_MAX_CONN", &o.SubmissionMaxConn, 1)
	durVar("SUBMISSION_GREETING_TIMEOUT", &o.SubmissionGreetingTimeout, false)
	intVar("BOUNCE_MIN", &o.BounceMin, 1)
	durVar("DIAL_TIMEOUT", &o.DialTimeout, false)
	durVar("CMD_TIMEOUT", &o.CmdTimeout, false)
	durVar("DATA_TIMEOUT", &o.DataTimeout, false)
	durVar("JOB_TIMEOUT", &o.JobTimeout, false)
	durVar("POLL", &o.Poll, false)
	durVar("RETRY_MIN", &o.RetryMin, false)
	durVar("RETRY_MAX", &o.RetryMax, false)
	durVar("MAX_AGE", &o.MaxAge, false)
	durVar("DELAY_NOTIFY", &o.DelayNotify, true)
	durVar("RETENTION", &o.Retention, false)
	boolVar("MTA_STS", &o.MTASTS)
	boolVar("DANE", &o.DANE)
	o.DNSServer = get("DNS_SERVER")
	if o.DNSServer == "" {
		o.DNSServer = strings.TrimSpace(cfg.Getenv("UPLANCEMAIL_INBOUND_DNS_SERVER"))
	}
	boolVar("HOLD_FLAGGED", &o.HoldFlagged)
	if v := get("BOUNCE_RATE"); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f <= 0 || f > 1 {
			errs = append(errs, "UPLANCEMAIL_OUTBOUND_BOUNCE_RATE: want a ratio in (0, 1]")
		} else {
			o.BounceRate = f
		}
	}
	if v := strings.ToLower(get("IP_MODE")); v != "" {
		switch v {
		case "prefer-ipv4", "prefer-ipv6", "ipv4", "ipv6":
			o.IPMode = v
		default:
			errs = append(errs, "UPLANCEMAIL_OUTBOUND_IP_MODE: want prefer-ipv4, prefer-ipv6, ipv4 or ipv6")
		}
	}
	if v := get("SOURCE_IP"); v != "" {
		if o.SourceIP = net.ParseIP(v); o.SourceIP == nil {
			errs = append(errs, "UPLANCEMAIL_OUTBOUND_SOURCE_IP: not an IP address")
		}
	}
	pools, err := sendpool.FromEnv(cfg.Getenv)
	if err != nil {
		errs = append(errs, err.Error())
	}
	o.Pools = pools
	intVar("POOL_WORKERS", &o.PoolWorkers, 1)
	intVar("POOL_PER_DOMAIN", &o.PoolPerDomain, 1)
	int64Var := func(name string, p *int64, min int64) {
		if v := get(name); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < min {
				errs = append(errs, fmt.Sprintf("UPLANCEMAIL_OUTBOUND_%s: want an integer >= %d", name, min))
				return
			}
			*p = n
		}
	}
	int64Var("POOL_WARMUP_START", &o.WarmupStart, 1)
	int64Var("POOL_WARMUP_TARGET", &o.WarmupTarget, 1)
	if v := get("POOL_WARMUP_FACTOR"); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < 1 || f > 10 {
			errs = append(errs, "UPLANCEMAIL_OUTBOUND_POOL_WARMUP_FACTOR: want a factor between 1 and 10, like 1.5")
		} else {
			o.WarmupFactor = f
		}
	}
	if o.WarmupTarget < o.WarmupStart {
		o.WarmupTarget = o.WarmupStart
	}
	o.UnsubSecret = get("UNSUBSCRIBE_SECRET")
	boolVar("UNSUBSCRIBE_ROTATE", &o.UnsubRotate)
	if v := get("POOL_BULK_RCPTS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			errs = append(errs, "UPLANCEMAIL_OUTBOUND_POOL_BULK_RCPTS: want an integer >= 0 (0 = only mail marked as bulk)")
		} else {
			o.PoolBulkRcpts = n
		}
	}
	if o.RetryMax < o.RetryMin {
		o.RetryMax = o.RetryMin
	}
	if len(errs) > 0 {
		return o, fmt.Errorf("outbound: %s", strings.Join(errs, "; "))
	}
	return o, nil
}
