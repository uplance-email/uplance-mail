// Package webmail is the HTTP API of the mail client: mailboxes, message
// lists, reading, search, flags/move/delete, drafts, compose + send,
// attachments, threads. Owner: the "mail" feature agent, together with
// web/src/features/mail.
//
// Routes (this package owns these prefixes):
//
//	/api/mailboxes*  /api/messages*  /api/threads*  /api/search*
//	/api/drafts*     /api/send*      /api/attachments*
//	/api/mail/*      (the zero-access web client, browser.go)
//
// GET /api/threads lists a mailbox by conversation (threads.go); POST
// /api/send may park the message for the undo-send window or a scheduled
// time (outbox.go); POST /api/messages/snooze puts messages away until a
// time (snooze.go).
//
// Seams used: a.Store (store.ListMessages, StoreFlags, MoveMessages, Expunge,
// SearchMessages, AppendRaw, ListIdentities, ...), a.Outbound.Submit for
// sending (submit.KindUser), internal/mailmsg for parsing, a.Bus only
// indirectly (the client listens on GET /api/events).
//
// Own state: the table webmail_contacts (addresses the user has written to,
// for autocomplete), webmail_draft_uploads (which uploads a draft used) and
// uploaded attachments waiting to be sent, kept as files under
// <data>/webmail/uploads/<user id>/ (capped per user) and removed when sent,
// when their draft is discarded, or after a day. webmail_outbox holds sent
// messages during the undo-send window or until their scheduled time
// (outbox.go); webmail_snoozes holds the wake times of snoozed messages
// (snooze.go); webmail_thread_heads (kept by triggers on messages) orders
// the conversation view.
package webmail

import (
	"context"
	"embed"
	"log/slog"
	"sync"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/config"
	_ "uplancemail/internal/dav" // dav_emails: address book contacts in the recipient autocomplete
	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

func init() {
	app.Register(app.Module{
		Name:       "webmail",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			h := newHandlers(a)
			handlersByApp.Store(a, h)
			h.routes(a)
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			if v, ok := handlersByApp.Load(a); ok {
				h := v.(*handlers)
				a.Go("webmail-outbox", func() error { return h.runOutbox(ctx) })
				a.Go("webmail-snooze", func() error { return h.runSnooze(ctx) })
			}
			up := uploadsFor(a)
			a.Go("webmail-uploads", func() error {
				t := time.NewTicker(time.Hour)
				defer t.Stop()
				for {
					up.sweep(uploadTTL)
					// Records of drafts removed outside the webmail (IMAP, emptied folder).
					if err := a.Store.Write(ctx, func(tx *store.Tx) error {
						_, err := tx.ExecContext(ctx, `DELETE FROM webmail_draft_uploads
							WHERE NOT EXISTS (SELECT 1 FROM messages m WHERE m.id = draft_id)`)
						return err
					}); err != nil && ctx.Err() == nil {
						a.Log.Warn("webmail: prune draft uploads", "err", err)
					}
					select {
					case <-ctx.Done():
						return nil
					case <-t.C:
					}
				}
			})
			return nil
		},
	})
}

var handlersByApp sync.Map // *app.App -> *handlers, for Start

type handlers struct {
	st      *store.Store
	bus     *events.Bus
	out     *submit.Switch
	cfg     *config.Config
	log     *slog.Logger
	api     *httpapi.Server
	uploads *uploads

	uploadUserRate *rateWindow // uploads per user and hour
	uploadIPRate   *rateWindow // uploads per client IP and hour
	compose        *inflight   // draft saves + sends in progress
	trainMinute    *rateWindow // browser training requests per user and minute
	trainDay       *rateWindow // ... and per user and day
	trainBytes     *byteBudget // decrypted training copies queued server-wide
	outboxKick     chan struct{}
	snoozeKick     chan struct{}
}

// Concurrent draft saves / sends: per user and server-wide.
const (
	composePerUser = 2
	composeTotal   = 32
)

func newHandlers(a *app.App) *handlers {
	return &handlers{st: a.Store, bus: a.Bus, outboxKick: make(chan struct{}, 1), snoozeKick: make(chan struct{}, 1), out: a.Outbound, cfg: a.Cfg, log: a.Log, api: a.API, uploads: uploadsFor(a),
		uploadUserRate: newRateWindow(uploadsPerUserHour, time.Hour),
		uploadIPRate:   newRateWindow(uploadsPerIPHour, time.Hour),
		compose:        newInflight(composePerUser, composeTotal),
		trainMinute:    newRateWindow(trainPerUserMinute, time.Minute),
		trainDay:       newRateWindow(trainPerUserDay, 24*time.Hour),
		trainBytes:     newByteBudget(trainQueueBytes, trainReserveTTL)}
}

func (h *handlers) routes(a *app.App) {
	api := a.API
	api.User("GET /api/mailboxes", h.listMailboxes)
	api.User("POST /api/mailboxes", h.createMailbox)
	api.User("PATCH /api/mailboxes/{id}", h.renameMailbox)
	api.User("DELETE /api/mailboxes/{id}", h.deleteMailbox)
	api.User("POST /api/mailboxes/{id}/empty", h.emptyMailbox)

	api.User("GET /api/messages", h.listMessages)
	api.User("GET /api/messages/{id}", h.getMessage)
	api.User("PATCH /api/messages/{id}", h.patchMessage)
	api.User("GET /api/messages/{id}/raw", h.rawMessage)
	api.User("GET /api/messages/{id}/attachments/{part}", h.downloadPart)
	api.User("POST /api/messages/flags", h.bulkFlags)
	api.User("POST /api/messages/move", h.bulkMove)
	api.User("POST /api/messages/delete", h.bulkDelete)
	api.User("POST /api/messages/archive", h.bulkArchive)
	api.User("POST /api/messages/spam", h.bulkSpam)
	api.User("POST /api/messages/notspam", h.bulkNotSpam)
	api.User("POST /api/messages/snooze", h.snooze)
	api.User("POST /api/messages/unsnooze", h.unsnooze)

	api.User("GET /api/threads", h.listThreads)
	api.User("GET /api/threads/{id}", h.getThread)

	api.User("GET /api/search", h.search)
	api.User("GET /api/search/contacts", h.contacts)

	api.User("POST /api/drafts", h.saveDraft)
	api.User("PUT /api/drafts/{id}", h.saveDraft)
	api.User("DELETE /api/drafts/{id}", h.deleteDraft)

	api.User("GET /api/send/identities", h.identities)
	api.User("POST /api/send", h.send)
	api.User("POST /api/send/{id}/cancel", h.cancelSend)
	api.User("PATCH /api/send/{id}", h.rescheduleSend)
	api.User("GET /api/send/scheduled", h.listScheduled)

	api.User("POST /api/attachments", h.upload)
	api.User("DELETE /api/attachments/{id}", h.deleteUpload)

	h.browserRoutes(api)
}
