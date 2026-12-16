package smtpin

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/emersion/go-message/textproto"
	"github.com/emersion/go-smtp"

	"uplancemail/internal/delivery"
	"uplancemail/internal/logip"
	"uplancemail/internal/netlimit"
	"uplancemail/internal/store"
)

// ServerName is how the server identifies its software in Received fields.
const ServerName = "Uplance Mail"

// Options configures the inbound server.
type Options struct {
	Hostname        string      // our FQDN (banner, Received header)
	MaxMessageBytes int64       // advertised via SIZE and enforced
	MaxRecipients   int         // per message; default 100
	TLSConfig       *tls.Config // enables STARTTLS when non-nil
	Logger          *slog.Logger

	EnvelopeCheckTimeout time.Duration // per stage for connect/mail/rcpt checks; default 20s
	DataCheckTimeout     time.Duration // for the whole data stage; default 2m

	// GreetingTimeout bounds the time from connect to HELO/EHLO (default
	// 60s); afterwards the normal 5 minute command timeout applies.
	GreetingTimeout time.Duration
	// Connection caps enforced before any SMTP work: per client (IPv4
	// address or IPv6 /64; default 20) and in total (default 2000).
	MaxConnsPerIP, MaxConns int
	// WarnPrivatePeers logs an error once if clients appear to come from a
	// private address (NAT hiding real client IPs; set in prod).
	WarnPrivatePeers bool
	// SpoolDir holds messages too large to keep in memory while the checks
	// run. They are plaintext, so they belong in the spool (RAM in prod),
	// never the OS temp dir. "" = $UPLANCEMAIL_SPOOL_DIR, else
	// store.DefaultSpoolDir.
	SpoolDir string
}

// Server is the inbound SMTP (MX) server.
type Server struct {
	st       *store.Store
	dl       *delivery.Service
	pipeline *Pipeline
	opts     Options
	log      *slog.Logger
	smtp     *smtp.Server

	// go-smtp's Serve registers its listener without checking whether the
	// server was shut down: a Shutdown that ran first would leave Serve in
	// Accept for ever. The listeners are kept, and closed, here as well.
	lmu       sync.Mutex
	closed    bool
	listeners []net.Listener

	spoolOnce sync.Once
}

// New wires the server. pipeline may be shared with the owner so checks can
// be added before Serve is called.
func New(st *store.Store, dl *delivery.Service, pipeline *Pipeline, opts Options) *Server {
	if opts.MaxRecipients <= 0 {
		opts.MaxRecipients = 100
	}
	if opts.EnvelopeCheckTimeout <= 0 {
		opts.EnvelopeCheckTimeout = 20 * time.Second
	}
	if opts.DataCheckTimeout <= 0 {
		opts.DataCheckTimeout = 2 * time.Minute
	}
	if opts.GreetingTimeout <= 0 {
		opts.GreetingTimeout = 60 * time.Second
	}
	if opts.MaxConnsPerIP <= 0 {
		opts.MaxConnsPerIP = 20
	}
	if opts.MaxConns <= 0 {
		opts.MaxConns = 2000
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if pipeline == nil {
		pipeline = &Pipeline{}
	}
	if opts.SpoolDir == "" {
		opts.SpoolDir = os.Getenv("UPLANCEMAIL_SPOOL_DIR")
	}
	if opts.SpoolDir == "" {
		opts.SpoolDir = store.DefaultSpoolDir()
	}
	s := &Server{st: st, dl: dl, pipeline: pipeline, opts: opts, log: opts.Logger}
	srv := smtp.NewServer(smtp.BackendFunc(s.newSession))
	srv.Domain = opts.Hostname
	// go-smtp refuses a message once it has read MaxMessageBytes, before it
	// reads the end of data, so one of exactly the limit would be refused.
	// It gets one byte more; spoolMessage enforces "at most" exactly, and
	// Mail refuses a SIZE over the limit.
	if opts.MaxMessageBytes > 0 {
		srv.MaxMessageBytes = opts.MaxMessageBytes + 1
	}
	srv.MaxRecipients = opts.MaxRecipients
	// Mail from internationalized addresses (RFC 6531) and with UTF-8 header
	// fields (RFC 6532) is stored as received; every parser on the way in
	// reads UTF-8. Outbound sends to such addresses with SMTPUTF8.
	srv.EnableSMTPUTF8 = true
	srv.ReadTimeout = 5 * time.Minute
	srv.WriteTimeout = 5 * time.Minute
	srv.TLSConfig = opts.TLSConfig
	srv.ErrorLog = slogAdapter{s.log}
	s.smtp = srv
	return s
}

type slogAdapter struct{ log *slog.Logger }

func (a slogAdapter) Printf(format string, v ...any) {
	a.log.Debug("smtp: " + logip.Text(strings.TrimSpace(fmt.Sprintf(format, v...))))
}
func (a slogAdapter) Println(v ...any) {
	a.log.Debug("smtp: " + logip.Text(strings.TrimSpace(fmt.Sprintln(v...))))
}

// Serve accepts connections on l until Shutdown. It returns nil after a
// clean shutdown. Connections over the per-client or total cap get a 421
// and are closed; clients that do not say HELO/EHLO within GreetingTimeout
// are dropped.
func (s *Server) Serve(l net.Listener) error {
	lim := netlimit.New(s.opts.MaxConnsPerIP, s.opts.MaxConns, "421 4.7.0 Too many connections from your address, try again later\r\n")
	lim.WarnPrivatePeers, lim.Logger = s.opts.WarnPrivatePeers, s.log
	wl := netlimit.GreetingTimeout(lim.Wrap(l), s.opts.GreetingTimeout)
	s.spoolOnce.Do(s.prepareSpool)
	s.lmu.Lock()
	if s.closed {
		s.lmu.Unlock()
		l.Close()
		return nil
	}
	s.listeners = append(s.listeners, wl)
	s.lmu.Unlock()
	err := s.smtp.Serve(wl)
	s.lmu.Lock()
	closed := s.closed
	s.lmu.Unlock()
	if closed {
		return nil
	}
	return err
}

// prepareSpool creates the spool dir and removes message files a crash left
// behind: they hold plaintext of mail that was never accepted. The OS temp
// dir is swept as well, where earlier versions spilled them.
func (s *Server) prepareSpool() {
	if err := os.MkdirAll(s.opts.SpoolDir, 0o700); err != nil {
		s.log.Error("smtp spool dir", "err", err)
	}
	for _, dir := range []string{s.opts.SpoolDir, os.TempDir()} {
		names, _ := filepath.Glob(filepath.Join(dir, spoolPattern))
		for _, name := range names {
			if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				s.log.Warn("removing stale smtp spool file failed", "err", err)
			}
		}
	}
}

// Shutdown stops accepting and waits for in-flight sessions until ctx ends.
func (s *Server) Shutdown(ctx context.Context) error {
	s.lmu.Lock()
	s.closed = true
	ls := s.listeners
	s.listeners = nil
	s.lmu.Unlock()
	err := s.smtp.Shutdown(ctx)
	// Closed here too: go-smtp may not have registered them yet. (A second
	// Close of one it did close fails harmlessly.)
	for _, l := range ls {
		l.Close()
	}
	if err != nil {
		s.smtp.Close()
	}
	return err
}

var (
	errTemp        = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "Temporary server error, please retry later"}
	errNoRelay     = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "Relay access denied"}
	errNoUser      = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "Recipient rejected"} // the same for unknown, disabled and deleted addresses
	errBadAddr     = &smtp.SMTPError{Code: 501, EnhancedCode: smtp.EnhancedCode{5, 1, 3}, Message: "Malformed address"}
	errRateLimited = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 7, 1}, Message: "Too many messages from you, please retry later"}
	errMailboxFul  = &smtp.SMTPError{Code: 452, EnhancedCode: smtp.EnhancedCode{4, 2, 2}, Message: "Mailbox full"}
	errNoForward   = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "Forwarding temporarily unavailable"}
	errLoop        = &smtp.SMTPError{Code: 554, EnhancedCode: smtp.EnhancedCode{5, 4, 6}, Message: "Too many hops (mail loop?)"}
	errTooLarge    = &smtp.SMTPError{Code: 552, EnhancedCode: smtp.EnhancedCode{5, 3, 4}, Message: "Message too large"}
	// A line over go-smtp's MaxLineLength (2000, twice RFC 5321's limit) is
	// the same line on every retry: refused for good, not 451.
	errLongLine = &smtp.SMTPError{Code: 554, EnhancedCode: smtp.EnhancedCode{5, 6, 0}, Message: "Message has a line longer than 2000 characters"}
	// A recipient that only forwards elsewhere cannot take mail from an
	// internationalized sender: the forward would carry the sender's SRS
	// form, a UTF-8 local part at our domain that no bounce can reach
	// (delivery.Service.Deliver). Refused for good, so the sender learns
	// now (RFC 6531 X.6.7).
	errNoEAIForward = &smtp.SMTPError{Code: 553, EnhancedCode: smtp.EnhancedCode{5, 6, 7},
		Message: "This recipient forwards mail elsewhere and cannot do so for internationalized (non-ASCII) addresses"}
)

const maxReceivedHeaders = 50

type session struct {
	srv  *Server
	conn *smtp.Conn
	s    *Session
	log  *slog.Logger
	size int64 // SIZE= announced at MAIL FROM, 0 if none

	closeOnce sync.Once
}

func (s *Server) newSession(c *smtp.Conn) (smtp.Session, error) {
	var idb [6]byte
	rand.Read(idb[:])
	st := &Session{ID: hex.EncodeToString(idb[:]), HELO: c.Hostname()}
	if nc := c.Conn(); nc != nil {
		netlimit.Greeted(nc)
		st.RemoteAddr = nc.RemoteAddr()
		if ap, err := netip.ParseAddrPort(st.RemoteAddr.String()); err == nil {
			st.RemoteIP = ap.Addr().Unmap()
		}
	}
	if cs, ok := c.TLSConnectionState(); ok {
		st.TLS = &cs
	}
	sess := &session{srv: s, conn: c, s: st,
		// No connecting address in the log (internal/logip); the session id
		// ties the lines together.
		log: s.log.With("sid", st.ID, logip.Attr("remote", st.RemoteIP.String()), "helo", logip.HELO(st.HELO))}
	ctx, cancel := context.WithTimeout(context.Background(), s.opts.EnvelopeCheckTimeout)
	defer cancel()
	d, by := s.pipeline.run(sess.onPanic, func(c Check) (Decision, bool) {
		if cc, ok := c.(ConnectChecker); ok {
			return cc.CheckConnect(ctx, st), true
		}
		return Decision{}, false
	})
	if err := d.err(); err != nil {
		sess.log.Info("connection rejected", "check", by, "reply", logip.Text(d.Message))
		sess.logTx("connect", by, err, nil, nil)
		sess.notifyClosed() // go-smtp never calls Logout for a rejected session
		return nil, err
	}
	return sess, nil
}

func (x *session) notifyClosed() {
	x.closeOnce.Do(func() {
		for _, c := range x.srv.pipeline.Checks() {
			cn, ok := c.(CloseNotifier)
			if !ok {
				continue
			}
			func() {
				defer func() {
					if v := recover(); v != nil {
						x.onPanic(c.Name(), v)
					}
				}()
				cn.SessionClosed(x.s)
			}()
		}
	})
}

func (x *session) onPanic(name string, v any) {
	x.log.Error("inbound check panicked", "check", name, "panic", fmt.Sprint(v))
}

func (x *session) Reset() {
	x.s.MailFrom, x.s.Rcpts, x.s.values, x.size = "", nil, nil, 0
	x.s.UTF8 = false
	x.s.Auth = delivery.SenderAuth{}
	// A client may send EHLO again without a new session being created.
	if h := x.conn.Hostname(); h != "" {
		x.s.HELO = h
	}
}

func (x *session) Logout() error {
	x.notifyClosed()
	return nil
}

func (x *session) Mail(from string, opts *smtp.MailOptions) error {
	x.Reset()
	x.s.MailFrom = from
	if from != "" {
		// An internationalized sender (RFC 6531) is fine, but its local part
		// must be UTF-8: it goes into Return-Path as it is.
		if _, _, err := store.SplitAddress(from); err != nil || !utf8.ValidString(from) {
			x.logTx("mail", "syntax", errBadAddr, nil, nil)
			x.s.MailFrom = ""
			return errBadAddr
		}
	}
	if opts != nil {
		x.size = opts.Size
		x.s.UTF8 = opts.UTF8
		if limit := x.srv.opts.MaxMessageBytes; limit > 0 && opts.Size > limit {
			x.logTx("mail", "size", errTooLarge, nil, nil)
			x.s.MailFrom = ""
			return errTooLarge
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), x.srv.opts.EnvelopeCheckTimeout)
	defer cancel()
	d, by := x.srv.pipeline.run(x.onPanic, func(c Check) (Decision, bool) {
		if mc, ok := c.(MailChecker); ok {
			return mc.CheckMail(ctx, x.s), true
		}
		return Decision{}, false
	})
	if err := d.err(); err != nil {
		x.log.Info("MAIL rejected", "from", from, "check", by, "reply", logip.Text(d.Message))
		x.logTx("mail", by, err, nil, nil)
		x.s.MailFrom = ""
		return err
	}
	return nil
}

func (x *session) Rcpt(to string, _ *smtp.RcptOptions) error {
	check, err := x.rcpt(to)
	if err != nil {
		x.logRcpt(to, check, err)
	}
	return err
}

// rcpt does the work of Rcpt; check names what refused the recipient.
func (x *session) rcpt(to string) (check string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), x.srv.opts.EnvelopeCheckTimeout)
	defer cancel()
	route, err := x.srv.dl.Resolve(ctx, to)
	switch {
	case errors.Is(err, delivery.ErrNotLocal):
		x.log.Info("RCPT rejected: relay denied", "rcpt", to)
		return "relay", errNoRelay
	case errors.Is(err, delivery.ErrNoSuchUser):
		x.log.Info("RCPT rejected: no such user", "rcpt", to)
		return "recipient", errNoUser
	case err != nil:
		x.log.Error("RCPT resolve failed", "rcpt", to, "err", err)
		return "temporary", errTemp
	}
	// Our local parts are ASCII (store.ValidNewLocalPart): a UTF-8 one is
	// unknown here, even where a catch-all would take any other name.
	if store.UTF8LocalPart(to) {
		x.log.Info("RCPT rejected: no such user (non-ASCII local part)", "rcpt", to)
		return "recipient", errNoUser
	}
	if len(route.Users) == 0 && !route.Intake && len(route.External) > 0 && store.UTF8LocalPart(x.s.MailFrom) {
		x.log.Info("RCPT rejected: forward-only address, internationalized sender", "rcpt", to)
		return "forward", errNoEAIForward
	}
	// A route that also forwards needs the outbound queue even when it has
	// local mailboxes: accepting it would silently drop the external copy.
	if len(route.External) > 0 && !x.srv.dl.CanForward() {
		x.log.Warn("RCPT deferred: address forwards but no outbound queue installed", "rcpt", to)
		return "forward", errNoForward
	}
	// Advisory quota check when the address maps to exactly one mailbox;
	// the store enforces the real limit on append.
	if len(route.Users) == 1 && len(route.External) == 0 {
		ok, err := x.srv.dl.HasRoom(ctx, route.Users[0], max(x.size, 1))
		if err != nil {
			x.log.Error("quota lookup failed", "rcpt", to, "err", err)
			return "temporary", errTemp
		}
		if !ok {
			x.log.Info("RCPT deferred: mailbox full", "rcpt", to)
			return "quota", errMailboxFul
		}
	}
	rcpt := Recipient{Address: route.Rcpt, Route: route}
	d, by := x.srv.pipeline.run(x.onPanic, func(c Check) (Decision, bool) {
		if rc, ok := c.(RcptChecker); ok {
			return rc.CheckRcpt(ctx, x.s, rcpt), true
		}
		return Decision{}, false
	})
	if err := d.err(); err != nil {
		x.log.Info("RCPT rejected", "rcpt", to, "check", by, "reply", logip.Text(d.Message))
		return by, err
	}
	x.s.Rcpts = append(x.s.Rcpts, rcpt)
	return "", nil
}

func (x *session) Data(r io.Reader) error {
	if len(x.s.Rcpts) == 0 {
		return &smtp.SMTPError{Code: 503, EnhancedCode: smtp.EnhancedCode{5, 5, 1}, Message: "No valid recipients"}
	}
	sp, err := spoolMessage(r, x.srv.opts.SpoolDir, x.srv.opts.MaxMessageBytes)
	if err != nil {
		var se *smtp.SMTPError
		switch {
		case errors.As(err, &se):
			x.logTx("data", "receive", se, nil, nil)
			return se
		case errors.Is(err, errSpoolTooLarge):
			x.logTx("data", "size", errTooLarge, nil, nil)
			return errTooLarge
		case errors.Is(err, smtp.ErrTooLongLine):
			x.logTx("data", "syntax", errLongLine, nil, nil)
			return errLongLine
		}
		x.log.Warn("receiving DATA failed", "err", err)
		x.logTx("data", "receive", errTemp, nil, nil)
		return errTemp
	}
	defer sp.Close()

	msg := &Message{Session: x.s, Size: sp.size, open: sp.Open}
	if rc, err := sp.Open(); err == nil {
		// A malformed header block is not a reason to refuse mail; checks
		// then simply see an empty header.
		msg.Header, _ = textproto.ReadHeader(bufio.NewReader(rc))
		rc.Close()
	}
	if len(msg.Header.Values("Received")) > maxReceivedHeaders {
		x.logTx("data", "loop", errLoop, msg, nil)
		return errLoop
	}

	ctx, cancel := context.WithTimeout(context.Background(), x.srv.opts.DataCheckTimeout)
	defer cancel()
	d, by := x.srv.pipeline.run(x.onPanic, func(c Check) (Decision, bool) {
		if dc, ok := c.(DataChecker); ok {
			return dc.CheckData(ctx, msg), true
		}
		return Decision{}, false
	})
	if err := d.err(); err != nil {
		x.log.Info("message rejected", "from", x.s.MailFrom, "check", by, "reply", logip.Text(d.Message))
		x.logTx("data", by, err, msg, nil)
		return err
	}
	res, err := x.deliver(ctx, msg)
	x.logTx("delivery", deliveryCheck(err), err, msg, res)
	return err
}

// deliver stores the message once and hands it to the delivery service,
// which files it for every destination in one transaction.
func (x *session) deliver(ctx context.Context, msg *Message) (*delivery.Result, error) {
	// Trace fields go on top: Return-Path, our Received, then whatever the
	// checks added, then the message as received (minus removed fields).
	var head bytes.Buffer
	fmt.Fprintf(&head, "Return-Path: <%s>\r\n", x.s.MailFrom)
	head.WriteString(x.receivedHeader())
	raw, err := msg.stored(head.Bytes())
	if err != nil {
		x.log.Error("reopen spool failed", "err", err)
		return nil, errTemp
	}
	defer raw.Close()

	// The size limit was applied to the message as received (spoolMessage).
	prep, err := x.srv.st.PrepareReceived(ctx, raw, int64(head.Len()+msg.added.Len()))
	if err != nil {
		if errors.Is(err, store.ErrTooLarge) {
			return nil, errTooLarge
		}
		x.log.Error("storing message failed", "err", err)
		return nil, errTemp
	}
	defer prep.Close()

	env := delivery.Envelope{MailFrom: x.s.MailFrom, Junk: msg.Spam.IsSpam, Source: "smtp", Auth: x.s.Auth, RemoteIP: x.s.RemoteIP}
	for _, rc := range x.s.Rcpts {
		env.Routes = append(env.Routes, rc.Route)
	}
	// SMTP gives one reply for all recipients, so delivery is all or nothing
	// (except recipients over quota, which are skipped while others succeed).
	res, err := x.srv.dl.Deliver(ctx, env, prep)
	switch {
	case errors.Is(err, store.ErrQuotaExceeded):
		x.log.Info("message deferred: mailbox full", "from", x.s.MailFrom)
		return nil, errMailboxFul
	case errors.Is(err, delivery.ErrRateLimited):
		x.log.Info("message deferred: sender over a rate limit", "from", x.s.MailFrom)
		return nil, errRateLimited
	case err != nil:
		x.log.Error("delivery failed", "from", x.s.MailFrom, "err", err)
		return nil, errTemp
	}
	for _, d := range res.Delivered {
		if d.Message == nil {
			x.log.Info("discarded by rule", "from", x.s.MailFrom, "rcpt", d.Rcpt, "user", d.UserID)
			continue
		}
		x.log.Info("delivered", "from", x.s.MailFrom, "rcpt", d.Rcpt, "user", d.UserID, "mailbox", d.Message.MailboxID,
			"uid", d.Message.UID, "size", d.Message.Size, "spam", msg.Spam.IsSpam, "msgid", d.Message.MessageID)
	}
	if len(res.Forwarded) > 0 {
		x.log.Info("forwarded", "from", x.s.MailFrom, "targets", len(res.Forwarded))
	}
	return res, nil
}

// ---------------------------------------------------------------- transaction log

// logTx publishes the outcome of the current transaction (see
// EventTransaction). err is the SMTP reply for a refusal, nil for an
// accepted message; msg and res are set from the data stage on.
func (x *session) logTx(stage, check string, err error, msg *Message, res *delivery.Result) {
	tl := x.txLog(stage, check, err)
	for _, r := range x.s.Rcpts {
		tl.Rcpts = append(tl.Rcpts, r.Address)
	}
	if msg != nil {
		tl.Size = msg.Size
		tl.MessageID = strings.Trim(strings.TrimSpace(msg.Header.Get("Message-Id")), "<>")
		if len(tl.MessageID) > 300 {
			tl.MessageID = tl.MessageID[:300]
		}
		tl.Spam, tl.SpamScore, tl.SpamReasons = msg.Spam.IsSpam, msg.Spam.Score, msg.Spam.Reasons
	}
	if res != nil {
		for _, d := range res.Delivered {
			dl := DeliveredLog{Rcpt: d.Rcpt, UserID: d.UserID, Discarded: d.Message == nil}
			if d.Message != nil {
				dl.MailboxID = d.Message.MailboxID
			}
			tl.Delivered = append(tl.Delivered, dl)
		}
		tl.Forwarded = res.Forwarded
		for _, d := range res.OverQuota {
			tl.OverQuota = append(tl.OverQuota, d.Rcpt)
		}
	}
	x.srv.pipeline.publish(tl)
}

// logRcpt publishes a refused RCPT TO as a transaction of its own.
func (x *session) logRcpt(to, check string, err error) {
	tl := x.txLog("rcpt", check, err)
	tl.Rcpts = []string{to}
	x.srv.pipeline.publish(tl)
}

func (x *session) txLog(stage, check string, err error) *TransactionLog {
	tl := &TransactionLog{At: time.Now(), SessionID: x.s.ID, HELO: x.s.HELO, MailFrom: x.s.MailFrom,
		Stage: stage, Outcome: "delivered", Check: check}
	if x.s.RemoteIP.IsValid() {
		tl.RemoteIP = x.s.RemoteIP.String()
	}
	if x.s.TLS != nil {
		tl.TLS = tls.VersionName(x.s.TLS.Version)
	}
	if err != nil {
		tl.Outcome, tl.Code, tl.Reason = "deferred", 451, err.Error()
		var se *smtp.SMTPError
		if errors.As(err, &se) {
			tl.Code, tl.Reason = se.Code, se.Message
			if se.EnhancedCode != (smtp.EnhancedCode{}) && se.EnhancedCode != smtp.NoEnhancedCode {
				tl.Enhanced = fmt.Sprintf("%d.%d.%d", se.EnhancedCode[0], se.EnhancedCode[1], se.EnhancedCode[2])
			}
		}
		if tl.Code >= 500 {
			tl.Outcome = "rejected"
		}
	}
	return tl
}

// deliveryCheck names the reason a delivery attempt failed ("" on success).
func deliveryCheck(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errMailboxFul):
		return "quota"
	case errors.Is(err, errTooLarge):
		return "size"
	}
	return "store"
}

func (x *session) receivedHeader() string {
	proto := "ESMTP"
	tlsInfo := ""
	if x.s.TLS != nil {
		proto = "ESMTPS"
		tlsInfo = fmt.Sprintf("\r\n\t(using %s with cipher %s)", tls.VersionName(x.s.TLS.Version), tls.CipherSuiteName(x.s.TLS.CipherSuite))
	}
	if x.s.UTF8 {
		proto = "UTF8SMTP" + strings.TrimPrefix(proto, "ESMTP") // RFC 6531 section 3.7.3
	}
	ip := "unknown"
	if x.s.RemoteIP.IsValid() {
		ip = x.s.RemoteIP.String()
	}
	helo := sanitizeAtom(x.s.HELO)
	forClause := ""
	if len(x.s.Rcpts) == 1 {
		forClause = fmt.Sprintf("\r\n\tfor <%s>", x.s.Rcpts[0].Address)
	}
	return fmt.Sprintf("Received: from %s ([%s])%s\r\n\tby %s (%s) with %s id %s%s;\r\n\t%s\r\n",
		helo, ip, tlsInfo, x.srv.opts.Hostname, ServerName, proto, x.s.ID, forClause, time.Now().Format(time.RFC1123Z))
}

func sanitizeAtom(s string) string {
	s = strings.Map(func(r rune) rune {
		if r <= ' ' || r >= 0x7f || strings.ContainsRune("()<>;\\\"", r) {
			return -1
		}
		return r
	}, s)
	if s == "" {
		return "unknown"
	}
	if len(s) > 255 {
		s = s[:255]
	}
	return s
}

// ---------------------------------------------------------------- spool

var errSpoolTooLarge = errors.New("smtpin: message too large")

// spool holds a received message so checks can read it more than once:
// in memory when small, in a file in the spool dir otherwise.
type spool struct {
	mem  []byte
	file *os.File
	size int64
}

const spoolMemLimit = 1 << 20

// spoolPattern names spilled messages (os.CreateTemp pattern and glob).
const spoolPattern = "uplancemail-smtp-*"

func spoolMessage(r io.Reader, dir string, maxSize int64) (*spool, error) {
	sp := &spool{}
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(r, spoolMemLimit+1))
	if err != nil {
		return nil, err
	}
	sp.size = n
	if maxSize > 0 && n > maxSize {
		return nil, errSpoolTooLarge
	}
	if n <= spoolMemLimit {
		sp.mem = buf.Bytes()
		return sp, nil
	}
	if dir == "" {
		// Never fall back to os.TempDir: that is disk on most hosts.
		return nil, errors.New("smtpin: no spool dir")
	}
	f, err := os.CreateTemp(dir, spoolPattern)
	if err != nil {
		return nil, err
	}
	sp.file = f
	if _, err := f.Write(buf.Bytes()); err != nil {
		sp.Close()
		return nil, err
	}
	rest := r
	if maxSize > 0 {
		rest = io.LimitReader(r, maxSize-n+1)
	}
	m, err := io.Copy(f, rest)
	if err != nil {
		sp.Close()
		return nil, err
	}
	sp.size += m
	if maxSize > 0 && sp.size > maxSize {
		sp.Close()
		return nil, errSpoolTooLarge
	}
	return sp, nil
}

// Open returns an independent reader over the spooled message.
func (sp *spool) Open() (io.ReadCloser, error) {
	if sp.file == nil {
		return io.NopCloser(bytes.NewReader(sp.mem)), nil
	}
	return io.NopCloser(io.NewSectionReader(sp.file, 0, sp.size)), nil
}

func (sp *spool) Close() {
	if sp.file != nil {
		name := sp.file.Name()
		sp.file.Close()
		os.Remove(name)
		sp.file = nil
	}
}
