// Package imap is the IMAP4rev1/IMAP4rev2 server for phone and desktop
// clients, built on github.com/emersion/go-imap/v2/imapserver. Owner: the
// "imap" feature agent.
//
// It is a pure adapter: all state lives in internal/store, which already
// models what IMAP needs. Mapping:
//
//	LOGIN / AUTHENTICATE      a.Auth.AuthenticateProtocol(ctx, "imap", login, password, ip)
//	LIST / LSUB / STATUS      Store.ListMailboxes (Mailbox: UIDValidity, UIDNext, HighestModSeq,
//	                          Total, Unseen, Subscribed, SpecialUse -> RFC 6154 attributes)
//	CREATE/DELETE/RENAME/SUB  Store.CreateMailbox / DeleteMailbox / RenameMailbox / SetMailboxSubscribed
//	SELECT                    Store.MailboxByName + Store.ListUIDs (sequence number = index + 1)
//	FETCH                     Store.MessagesByUID (cached envelope, flags, size, dates) + Store.OpenMessage
//	STORE (+UNCHANGEDSINCE)   Store.StoreFlags
//	APPEND                    Store.AppendRaw
//	COPY / MOVE (COPYUID)     Store.CopyMessages / MoveMessages
//	EXPUNGE / UID EXPUNGE     Store.Expunge{OnlyDeleted: true}
//	SEARCH                    Store.MessagesByUID + in-memory criteria; TEXT/BODY via Store.SearchMessages
//	CONDSTORE / QRESYNC       Message.ModSeq, Store.ChangedSince, Store.ExpungedSince (tombstones)
//	IDLE / unsolicited        a.Bus.Subscribe(userID, n); on Overflowed() resync from the store
//	QUOTA                     User.QuotaBytes / UsedBytes
//
// The hierarchy delimiter is store.Delimiter ("/"); INBOX is canonical and
// case-insensitive (store.CanonicalMailboxName). Read-only queries the typed
// API does not cover may use a.Store.Reader(); never write core tables.
//
// Listeners: in Start, a.Listen(app.ListenIMAP, a.Cfg.IMAPAddr) (STARTTLS)
// and a.Listen(app.ListenIMAPS, a.Cfg.IMAPSAddr) (implicit TLS) with
// a.TLS.TLSConfig(); plaintext LOGIN only after TLS (except in dev). Stop
// must close idle connections so shutdown is not held up by IDLE.
//
// Implementation notes:
//
//   - Every session keeps its own view of the selected mailbox (the UID list
//     the client knows; sequence number = index + 1) and the mailbox
//     HIGHESTMODSEQ it has synced to. Changes made elsewhere (webmail,
//     delivery, other IMAP sessions) arrive as bus events; the session then
//     diffs the store against its view and reports EXISTS / EXPUNGE / FETCH
//     FLAGS, in IDLE immediately and otherwise after the next command. An
//     overflowed subscription simply forces that diff.
//   - go-imap's imapserver (v2.0.0-beta.9, also the upstream head) parses
//     neither CONDSTORE/QRESYNC nor the QUOTA commands, so the server runs on
//     a patched copy in internal/third_party/goimap (see its README). The
//     imap package itself (types, imapclient in tests) is still upstream.
//   - CONDSTORE/QRESYNC (condstore.go): MODSEQ is always tracked, so NOMODSEQ
//     is never sent. Once a client sent a CONDSTORE enabling command, every
//     FETCH response with flags carries MODSEQ; once it enabled QRESYNC,
//     expunges are reported as VANISHED. SELECT (QRESYNC ...) and UID FETCH
//     (CHANGEDSINCE n VANISHED) answer from the expunge tombstones; when
//     those no longer reach back to the client's MODSEQ (pruned after 30
//     days), VANISHED (EARLIER) lists every UID that is gone instead.
//   - QUOTA (RFC 9208, read-only): one quota root "" per account with
//     STORAGE in KiB; an account without a limit has no limited resource.
//   - Settings (env): UPLANCEMAIL_IMAP_MAX_CONN_PER_IP (default 20),
//     UPLANCEMAIL_IMAP_MAX_CONN (default 5000), UPLANCEMAIL_IMAP_PLAINTEXT_AUTH
//     ("1"/"0"; default on in dev, off in prod), UPLANCEMAIL_IMAP_DEBUG=1 logs
//     the raw protocol (credentials included) to stderr.
package imap

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"

	"uplancemail/internal/app"
	"uplancemail/internal/netlimit"
	"uplancemail/internal/third_party/goimap/imapserver"
)

func init() {
	app.Register(app.Module{
		Name:  "imap",
		Start: start,
	})
}

// start binds the listeners and serves until ctx (cancelled when shutdown
// begins) is done; then the server closes its listeners and every
// connection, IDLE ones included. State is per App, so several servers can
// run in one process (tests).
func start(ctx context.Context, a *app.App) error {
	var tlsCfg *tls.Config
	if a.TLS != nil {
		tlsCfg = a.TLS.TLSConfig()
	}
	plain := a.Cfg.IsDev()
	if v := a.Cfg.Getenv("UPLANCEMAIL_IMAP_PLAINTEXT_AUTH"); v != "" {
		plain = v == "1" || strings.EqualFold(v, "true")
	}
	limits := netlimit.New(envInt(a, "UPLANCEMAIL_IMAP_MAX_CONN_PER_IP", 20), envInt(a, "UPLANCEMAIL_IMAP_MAX_CONN", 5000),
		"* BYE Too many connections from your address\r\n")
	limits.WarnPrivatePeers, limits.Logger = !a.Cfg.IsDev(), a.Log

	var ls []net.Listener
	closeAll := func() {
		for _, l := range ls {
			l.Close()
		}
	}
	l, err := a.Listen(app.ListenIMAP, a.Cfg.IMAPAddr)
	if err != nil {
		return err
	}
	// TLS handshake, STARTTLS and login must finish within preAuthTimeout;
	// session.Login lifts the deadline (netlimit.Greeted).
	preAuth := func(l net.Listener) net.Listener {
		return netlimit.GreetingTimeout(limits.Wrap(l), preAuthTimeout)
	}
	if l != nil {
		ls = append(ls, preAuth(l))
	}
	if tlsCfg != nil {
		l, err := a.Listen(app.ListenIMAPS, a.Cfg.IMAPSAddr)
		if err != nil {
			closeAll()
			return err
		}
		if l != nil {
			ls = append(ls, tls.NewListener(preAuth(l), tlsCfg))
		}
	} else {
		a.Log.Warn("imap: no TLS configuration, IMAPS (implicit TLS) and STARTTLS are disabled")
	}
	if len(ls) == 0 {
		return nil
	}
	srv := newServer(a, tlsCfg, plain)
	for _, l := range ls {
		a.Go("imap", func() error { return srv.Serve(l) })
	}
	a.Go("imap", func() error {
		<-ctx.Done()
		srv.Close()
		return nil
	})
	return nil
}

// preAuthTimeout bounds a connection from accept to a successful login.
var preAuthTimeout = time.Minute

func envInt(a *app.App, key string, def int) int {
	if v := a.Cfg.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// capabilities offered to clients. IMAP4rev2 implies most of the extensions
// listed for IMAP4rev1 clients; imapserver advertises each in the right
// connection state.
var capabilities = imap.CapSet{
	imap.CapIMAP4rev1:        {},
	imap.CapIMAP4rev2:        {},
	imap.CapNamespace:        {},
	imap.CapUIDPlus:          {},
	imap.CapESearch:          {},
	imap.CapSearchRes:        {},
	imap.CapListExtended:     {},
	imap.CapListStatus:       {},
	imap.CapMove:             {},
	imap.CapStatusSize:       {},
	imap.CapBinary:           {},
	imap.CapChildren:         {},
	imap.CapSpecialUse:       {},
	imap.CapCreateSpecialUse: {},
	imap.CapLiteralPlus:      {},
	imap.CapUnauthenticate:   {},
	imap.CapCondStore:        {},
	imap.CapQResync:          {},
	imap.CapQuota:            {},
	capQuotaResStorage:       {},
}

// capQuotaResStorage tells clients which quota resource is reported (RFC
// 9208 section 3.1).
const capQuotaResStorage imap.Cap = "QUOTA=RES-STORAGE"

func newServer(a *app.App, tlsCfg *tls.Config, plaintextAuth bool) *imapserver.Server {
	opts := &imapserver.Options{
		NewSession: func(c *imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return newSession(a, c), nil, nil
		},
		Caps:         capabilities,
		Logger:       slogLogger{a.Log},
		TLSConfig:    tlsCfg,
		InsecureAuth: plaintextAuth,
	}
	// The protocol trace holds passwords and mail, so only in development.
	if a.Cfg.Getenv("UPLANCEMAIL_IMAP_DEBUG") == "1" && a.Cfg.IsDev() {
		opts.DebugWriter = os.Stderr
	}
	return imapserver.New(opts)
}

func isDisconnect(msg string) bool {
	for _, s := range []string{"use of closed network connection", "connection reset by peer", "broken pipe", "i/o timeout"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// slogLogger adapts imapserver's Printf logging. Most of what it reports are
// client disconnects and timeouts, so it logs at debug level.
type slogLogger struct{ log *slog.Logger }

func (l slogLogger) Printf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	// A client that goes away during IDLE (or a connection closed by our own
	// shutdown) is routine, not an error.
	if isDisconnect(msg) {
		l.log.Debug("imap: " + msg)
		return
	}
	if strings.Contains(msg, "panic") || strings.HasPrefix(msg, "handling ") {
		l.log.Error("imap: " + msg)
		return
	}
	l.log.Debug("imap: " + msg)
}
