// Package notify tells people about things: admin alerts (an in-app
// notification center, e-mail with throttling and an optional daily digest,
// Web Push) and Web Push for every user on new INBOX mail. Owner: the
// notify feature, together with web/src/features/settings/notifications,
// web/src/features/admin/notifications and web/public/sw.js.
//
// Admin alerts come from bus events published to admins
// (diagnostics.blocklisted, outbound.held, outbound.suspended,
// outbound.flagged, backup.failed, backup.succeeded, auth.2fa_changed,
// domains.dkim_rotation_due, dav.over_limit, billing.risk,
// billing.attention, jobs.application, jobs.apply_limit, booking.paused) and
// from checks this module runs itself every few minutes: outbound queue
// backlog (notify.queue_backlog), free disk space of the data directory
// (notify.disk_low), TLS certificate expiry (notify.cert_expiring) and
// clamd reachability (notify.clamav_down). The copies of one event that
// were published to every admin collapse into one alert, and a repeat of
// the same alert within the dedupe window only bumps its count. After an
// alert is stored (or its read state changes) "notify.alert" is published
// to every admin so the unread badge can refresh. Alerts are in English;
// one with German texts too (Alert.TitleDE, so far booking.paused) is mailed
// in German to recipients whose account is not set to English (mail.go).
//
// Mail push: every "message.added" into a user's INBOX (never Junk) that is
// new and unseen goes to that user's subscribed devices, with sender and
// subject or, with the privacy option, only "New message". Push services
// answering 404/410 make the subscription disappear.
//
// Routes:
//
//	GET    /api/admin/notifications                       alerts, newest first (?limit=, cursor=, unread=1)
//	GET    /api/admin/notifications/unread                {count}
//	POST   /api/admin/notifications/{id}/read             mark one read
//	POST   /api/admin/notifications/read-all              mark all read
//	GET    /api/admin/notifications/settings              {settings, kinds[], admins[]}
//	PUT    /api/admin/notifications/settings              AdminSettings
//	POST   /api/admin/notifications/test                  raise a test alert through every channel
//	POST   /api/admin/notifications/checks/run            run the periodic checks now
//	GET    /api/notifications/push                        {publicKey, available, prefs, devices[]}
//	GET    /api/notifications/push/key                    {publicKey}
//	PUT    /api/notifications/prefs                       {privacy, mail, alerts}
//	POST   /api/notifications/push/subscriptions          {endpoint, keys{p256dh, auth}, label} -> device
//	POST   /api/notifications/push/unsubscribe            {endpoint}
//	DELETE /api/notifications/push/subscriptions/{id}
//	POST   /api/notifications/push/test                   {sent, failed, removed}
//
// Settings: "notify.admin" (AdminSettings JSON), "notify.vapid" (the VAPID
// key pair, generated once), "notify.digest_day" (UTC date of the last
// digest). Environment:
//
//	UPLANCEMAIL_NOTIFY_CHECK_INTERVAL  periodic checks (default 5m; "off")
//	UPLANCEMAIL_NOTIFY_PUSH_SUBJECT    VAPID subject (default mailto:postmaster@<hostname>)
//
// Read from other modules (never written): the outbound_messages /
// outbound_rcpts tables, the "inbound.settings" clamdAddr and
// UPLANCEMAIL_INBOUND_CLAMD_ADDR, a.TLS for the certificate.
//
// In offline mode (tests) nothing goes to push services and the network
// checks are skipped, unless a test installs fakes (testHooks).
package notify

import (
	"context"
	"embed"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/SherClockHolmes/webpush-go"

	"uplancemail/internal/app"
	"uplancemail/internal/events"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Event published to every admin when alerts change (new alert, read marks).
const EventAlert events.Type = "notify.alert"

func init() {
	var svc *service
	var cancel context.CancelFunc
	app.Register(app.Module{
		Name:       "notify",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			svc = newService(a)
			svc.routes()
			// The account tag of push payloads, for the account menu's list
			// (sw.js maps a click to the browser slot holding the account).
			a.API.SetAccountTag(svc.accountTagFor)
			current = svc
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			ctx, cancel = context.WithCancel(ctx)
			if err := svc.ensureVAPID(ctx); err != nil {
				svc.log.Warn("cannot set up web push keys", "err", err)
			}
			sub := a.Bus.SubscribeAll(512)
			a.Go("notify-events", func() error { svc.consume(ctx, sub); return nil })
			for range pushWorkers {
				a.Go("notify-push", func() error { svc.pushWorker(ctx); return nil })
			}
			a.Go("notify-loop", func() error { svc.loop(ctx); return nil })
			return nil
		},
		Stop: func(context.Context) error {
			if cancel != nil {
				cancel()
			}
			return nil
		},
	})
}

// current is the running service (tests reach it through export_test.go).
var current *service

type service struct {
	a     *app.App
	st    *store.Store
	bus   *events.Bus
	log   *slog.Logger
	now   func() time.Time
	hooks testHooks

	checkInterval time.Duration
	pushSubject   string

	pushQ   chan pushJob
	pushMu  sync.Mutex
	pushing map[int64]int // jobs queued or being sent, per user (maxUserJobs)

	vapidMu sync.RWMutex
	vapid   vapidKeys

	mailMu  sync.Mutex
	alertMu sync.Mutex
	recent  map[string]time.Time // collapse the per-admin copies of one event
}

// testHooks replace the network and the clock in tests.
type testHooks struct {
	pushClient webpush.HTTPClient // also allows http:// and private endpoints
	clock      func() time.Time
	observe    func(userID int64, p pushPayload) // every push about to be sent
	diskFree   func(dir string) (free, total int64, err error)
	clamd      func(ctx context.Context, addr string) error
	certNotAf  func() (time.Time, error)
}

func newService(a *app.App) *service {
	s := &service{a: a, st: a.Store, bus: a.Bus, log: a.Log.With("module", "notify"), now: time.Now,
		pushQ: make(chan pushJob, 256), pushing: map[int64]int{}, recent: map[string]time.Time{}}
	if testHooksInit != nil {
		s.hooks = *testHooksInit
		if s.hooks.clock != nil {
			s.now = s.hooks.clock
		}
	}
	s.checkInterval = 5 * time.Minute
	if v := strings.TrimSpace(a.Cfg.Getenv("UPLANCEMAIL_NOTIFY_CHECK_INTERVAL")); v == "off" {
		s.checkInterval = 0
	} else if d, err := time.ParseDuration(v); err == nil && d >= time.Minute {
		s.checkInterval = d
	}
	// "" = postmaster@ the system mail's domain, looked up per push
	// (pushSubjectFor): the domain may be verified after the start.
	s.pushSubject = strings.TrimSpace(a.Cfg.Getenv("UPLANCEMAIL_NOTIFY_PUSH_SUBJECT"))
	return s
}

// testHooksInit, when set by tests before the server starts, becomes the
// service's hooks.
var testHooksInit *testHooks

// loop flushes pending alert mail every minute, runs the checks every
// checkInterval and prunes old rows once a day.
func (s *service) loop(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	var lastCheck, lastPrune time.Time
	first := time.NewTimer(30 * time.Second)
	defer first.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-first.C:
		}
		now := s.now()
		if s.checkInterval > 0 && now.Sub(lastCheck) >= s.checkInterval {
			lastCheck = now
			cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			s.runChecks(cctx)
			cancel()
		}
		if err := s.flushMail(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("alert mail failed", "err", err)
		}
		if now.Sub(lastPrune) >= 24*time.Hour {
			lastPrune = now
			s.prune(ctx)
		}
	}
}

func (s *service) prune(ctx context.Context) {
	now := s.now()
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM notify_alerts WHERE last_at < ?`, now.Add(-90*24*time.Hour).UnixMilli()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM notify_mail_log WHERE sent_at < ?`, now.Add(-48*time.Hour).UnixMilli())
		return err
	})
	if err != nil && ctx.Err() == nil {
		s.log.Warn("prune failed", "err", err)
	}
}

// consume reads the bus: admin events become alerts, INBOX mail becomes push.
func (s *service) consume(ctx context.Context, sub *events.Subscription) {
	defer sub.Close()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-sub.C:
			if !ok {
				return
			}
			if sub.Overflowed() {
				s.log.Warn("notification events were dropped (bus overflow)")
			}
			switch {
			case ev.Type == events.MessageAdded:
				s.onMessageAdded(ctx, ev)
			case kindByType(string(ev.Type)) != nil && !strings.HasPrefix(string(ev.Type), "notify."):
				if err := s.onAdminEvent(ctx, ev); err != nil && ctx.Err() == nil {
					s.log.Warn("cannot record alert", "type", ev.Type, "err", err)
				}
			}
		}
	}
}
