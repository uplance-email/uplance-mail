// Package outbound is everything that sends mail: the durable queue, remote
// delivery (MX lookup, STARTTLS, retries with backoff), DKIM signing, bounce
// (DSN) generation, and the authenticated SMTP submission listeners
// (587 STARTTLS, 465 implicit TLS). Owner: the "outbound" feature agent.
//
// It implements submit.Submitter (internal/submit/submit.go is the contract;
// read it first) and installs it in Init with a.Outbound.Set(...). From that
// moment webmail, alias forwards, the rules stage and its own submission
// listeners all send through it.
//
// Obligations of the implementation:
//
//   - KindUser: verify a.Store.CanSendAs for MailFrom and the From header,
//     enforce a.Store.UserLimits (count recipients; a persistent counter such
//     as a.Auth.Hit / a.Store.CountRateEvents with bucket "outbound:user:<id>"),
//     return *submit.LimitError / submit.ErrSenderRefused.
//   - Keep the message with tx.RetainBlob in SubmitTx and tx.ReleaseBlob when
//     the last recipient is done; queue rows live in "outbound_" tables
//     (Module.Migrations) and are written in the caller's transaction.
//   - Local recipients (a.Delivery.Resolve succeeds) are delivered with
//     a.Delivery.Deliver, never over SMTP to ourselves.
//   - Sign with the sender domain's key (store.Domain.DKIMSelector /
//     DKIMPrivateKey, parsed by internal/dkimkeys) when it has one.
//   - Permanent failures and expired retries produce a DSN to MailFrom
//     (delivered locally with delivery.Envelope{IgnoreQuota: true} or queued
//     as KindSystem with the null sender). Never bounce a bounce.
//
// Listeners: in Start, a.Listen(app.ListenSubmission, a.Cfg.SubmissionAddr)
// and a.Listen(app.ListenSubmissions, a.Cfg.SubmissionsAddr) with
// a.TLS.TLSConfig(); authenticate with a.Auth.AuthenticateProtocol(ctx,
// "smtp", ...). Remote delivery must be behind an interface (dialer + MX
// resolver) so tests use local fakes; settings via UPLANCEMAIL_OUTBOUND_*.
// HTTP: /api/outbound/* (user) and /api/admin/outbound/* (queue admin).
//
// Implementation map: queue.go (Submitter, policy checks), worker.go
// (scheduler, local delivery, retries, results), remote.go (MX, STARTTLS,
// SMTP transaction), mtasts.go (RFC 8461), render.go (header fix-ups, DKIM),
// dsn.go (RFC 3464 reports), abuse.go (bounce-rate flags), billing.go (who
// pays: send/forward/queue-bytes caps, DKIM domain choice), netsafe.go
// (dialer refusing non-global addresses), submission.go
// (587/465), api.go (HTTP), config.go (UPLANCEMAIL_OUTBOUND_* settings),
// spamscan.go / spamflow.go / spamapi.go (outbound spam block: scan before
// remote delivery, hold for review, reject, suspend repeat offenders).
package outbound

import (
	"context"
	"crypto/tls"
	"embed"
	"errors"
	"strings"
	"sync"

	"uplancemail/internal/app"
	"uplancemail/internal/domains/mailsec"
	"uplancemail/internal/outbound/sendpool"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// queues maps each running app to its queue (tests run several servers and
// install network fakes per server).
var queues sync.Map

func queueOf(a *app.App) *Queue {
	v, _ := queues.Load(a)
	q, _ := v.(*Queue)
	return q
}

type moduleState struct {
	q      *Queue
	subs   []*submissionServer
	ctx    context.Context // the Start context: cancelled when this app shuts down
	cancel context.CancelFunc
}

func init() {
	var mu sync.Mutex
	states := map[*app.App]*moduleState{}

	app.Register(app.Module{
		Name:       "outbound",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			opts, err := loadOptions(a.Cfg)
			if err != nil {
				return err
			}
			lim, err := loadLimitOptions(a.Cfg)
			if err != nil {
				return err
			}
			q := newQueue(a.Store, a.Delivery, a.Outbound, a.Bus, a.Log.With("pkg", "outbound"), opts)
			q.lim = lim
			q.spam = newSpamGuard(a.Store, a.Cfg, q.log.With("part", "spam"))
			q.srsSecretEnv = a.Cfg.Getenv("UPLANCEMAIL_RULES_SRS_SECRET")
			q.publicURL = strings.TrimSuffix(a.Cfg.PublicURL, "/")
			q.auth = a.Auth
			q.spfInclude = sendpool.SPFInclude(a.Cfg.Getenv, mailsec.MXHost(a.Cfg))
			if !a.Cfg.Offline() {
				q.setNet(realNet(opts))
			}
			q.routes(a.API)
			a.Outbound.Set(q)
			queues.Store(a, q)
			mu.Lock()
			states[a] = &moduleState{q: q}
			mu.Unlock()
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			mu.Lock()
			st := states[a]
			mu.Unlock()
			st.ctx = ctx
			q := st.q
			if err := q.ensureUnsubSecret(ctx); err != nil {
				return err
			}
			rctx, cancel := context.WithCancel(ctx)
			st.cancel = cancel
			a.Go("outbound-queue", func() error { q.loop(rctx); return nil })

			tlsCfg := a.TLS.TLSConfig()
			for _, l := range []struct {
				name, addr string
				implicit   bool
			}{{app.ListenSubmission, a.Cfg.SubmissionAddr, false}, {app.ListenSubmissions, a.Cfg.SubmissionsAddr, true}} {
				if tlsCfg == nil {
					a.Log.Warn("no TLS configuration: submission listeners disabled")
					break
				}
				ln, err := a.Listen(l.name, l.addr)
				if err != nil {
					return err
				}
				if ln == nil {
					continue
				}
				srv := newSubmissionServer(q, a.Store, a.Auth, a.Outbound, tlsCfg, a.Cfg.MaxMessageBytes, q.log.With("listener", l.name))
				if l.implicit {
					ln = tls.NewListener(ln, tlsCfg)
				}
				st.subs = append(st.subs, srv)
				a.Go(l.name, func() error { return srv.serve(ln) })
			}
			return nil
		},
		Stop: func(ctx context.Context) error {
			// Stop has no *App: the app being stopped is the one whose Start
			// context was cancelled (App.Shutdown cancels it before Stop).
			mu.Lock()
			var a *app.App
			var st *moduleState
			for k, v := range states {
				if v.ctx != nil && v.ctx.Err() != nil {
					a, st = k, v
					break
				}
			}
			if st == nil {
				mu.Unlock()
				return nil
			}
			delete(states, a)
			mu.Unlock()
			queues.Delete(a)
			var errs []error
			for _, s := range st.subs {
				if err := s.shutdown(ctx); err != nil {
					errs = append(errs, err)
				}
			}
			if st.cancel != nil {
				st.cancel()
			}
			if err := st.q.waitIdle(ctx); err != nil {
				errs = append(errs, err)
			}
			return errors.Join(errs...)
		},
	})
}
