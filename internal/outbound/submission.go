package outbound

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"uplancemail/internal/auth"
	"uplancemail/internal/logip"
	"uplancemail/internal/netlimit"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// submissionServer is the authenticated SMTP submission service (RFC 6409):
// port 587 with mandatory STARTTLS before AUTH, port 465 with implicit TLS.
// It never relays for unauthenticated clients.
type submissionServer struct {
	q       *Queue
	st      *store.Store
	auth    *auth.Service
	out     submit.Submitter
	log     *slog.Logger
	maxSize int64
	srv     *smtp.Server

	// go-smtp's Serve registers its listener without checking whether the
	// server was shut down: a shutdown that ran first would leave Serve in
	// Accept for ever. The listeners are kept, and closed, here as well.
	lmu       sync.Mutex
	closed    bool
	listeners []net.Listener
}

func newSubmissionServer(q *Queue, st *store.Store, as *auth.Service, out submit.Submitter, tlsCfg *tls.Config, maxSize int64, log *slog.Logger) *submissionServer {
	s := &submissionServer{q: q, st: st, auth: as, out: out, log: log, maxSize: maxSize}
	srv := smtp.NewServer(smtp.BackendFunc(s.newSession))
	srv.Domain = q.opts.Hostname
	srv.MaxMessageBytes = maxSize
	srv.MaxRecipients = q.opts.SubmissionMaxRcpts
	srv.ReadTimeout = 10 * time.Minute
	srv.WriteTimeout = 10 * time.Minute
	srv.TLSConfig = tlsCfg
	srv.AllowInsecureAuth = false // AUTH only once the connection is encrypted
	// Mail clients may send to internationalized addresses (RFC 6531) and
	// with UTF-8 address fields (RFC 6532); the queue sends such mail with
	// SMTPUTF8 (eai.go). The sender stays one of the account's (ASCII)
	// addresses: CanSendAs decides as before.
	srv.EnableSMTPUTF8 = true
	srv.ErrorLog = smtpLog{log}
	s.srv = srv
	return s
}

type smtpLog struct{ log *slog.Logger }

func (l smtpLog) Printf(format string, v ...any) {
	l.log.Debug("smtp: " + logip.Text(strings.TrimSpace(fmt.Sprintf(format, v...))))
}
func (l smtpLog) Println(v ...any) {
	l.log.Debug("smtp: " + logip.Text(strings.TrimSpace(fmt.Sprintln(v...))))
}

// serve accepts on l (plain, or a tls.NewListener for port 465). Before any
// SMTP or TLS work, connections are capped per client and in total, and a
// client must log in (for 465: after the handshake) within the greeting
// timeout.
func (s *submissionServer) serve(l net.Listener) error {
	o := s.q.opts
	lim := netlimit.New(o.SubmissionMaxConnPerIP, o.SubmissionMaxConn, "421 4.7.0 Too many connections from your address, try again later\r\n")
	l = netlimit.UnderTLS(l, s.srv.TLSConfig, func(raw net.Listener) net.Listener {
		return netlimit.GreetingTimeout(lim.Wrap(raw), o.SubmissionGreetingTimeout)
	})
	s.lmu.Lock()
	if s.closed {
		s.lmu.Unlock()
		l.Close()
		return nil
	}
	s.listeners = append(s.listeners, l)
	s.lmu.Unlock()
	err := s.srv.Serve(l)
	s.lmu.Lock()
	closed := s.closed
	s.lmu.Unlock()
	if closed {
		return nil
	}
	return err
}

// shutdown stops accepting and waits for in-flight sessions until ctx ends.
func (s *submissionServer) shutdown(ctx context.Context) error {
	s.lmu.Lock()
	s.closed = true
	ls := s.listeners
	s.listeners = nil
	s.lmu.Unlock()
	err := s.srv.Shutdown(ctx)
	// Closed here too: go-smtp may not have registered them yet. (A second
	// Close of one it did close fails harmlessly.)
	for _, l := range ls {
		l.Close()
	}
	if err != nil {
		s.srv.Close()
		return err
	}
	return nil
}

var (
	errAuthRequired  = &smtp.SMTPError{Code: 530, EnhancedCode: smtp.EnhancedCode{5, 7, 0}, Message: "Authentication required"}
	errAuthRateLimit = &smtp.SMTPError{Code: 454, EnhancedCode: smtp.EnhancedCode{4, 7, 0}, Message: "Too many failed logins, try again later"}
	errAuthTemp      = &smtp.SMTPError{Code: 454, EnhancedCode: smtp.EnhancedCode{4, 7, 0}, Message: "Temporary authentication failure"}
	errSenderDenied  = &smtp.SMTPError{Code: 553, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "Sender address not allowed for this account"}
	errFromDenied    = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "From header address not allowed for this account"}
	errNullSender    = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "Null sender not allowed for submission"}
	errBadAddress    = &smtp.SMTPError{Code: 501, EnhancedCode: smtp.EnhancedCode{5, 1, 3}, Message: "Malformed address"}
	errTooManyRcpts  = &smtp.SMTPError{Code: 452, EnhancedCode: smtp.EnhancedCode{4, 5, 3}, Message: "Too many recipients"}
	errSizeExceeded  = &smtp.SMTPError{Code: 552, EnhancedCode: smtp.EnhancedCode{5, 3, 4}, Message: "Message too large"}
	errNeedMail      = &smtp.SMTPError{Code: 503, EnhancedCode: smtp.EnhancedCode{5, 5, 1}, Message: "MAIL first"}
	errTempFailure   = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "Temporary server error, please retry later"}
	// errAuthExpired ends a connection whose login is no longer valid. It
	// says the same for every reason (suspension, a reset, a password
	// change, a revoked app password), like a failed login.
	errAuthExpired = &smtp.SMTPError{Code: 421, EnhancedCode: smtp.EnhancedCode{4, 7, 0}, Message: "Authentication no longer valid, closing connection"}
)

type subSession struct {
	s    *submissionServer
	conn *smtp.Conn
	// ip is the client's address, for the in-memory login limits only: it
	// is never logged, stored or written into the message (privacy).
	ip        string
	user      *store.User // AuthEpoch as of login
	authFails int
	revoked   bool // the login stopped being valid; the connection is closing
	from      string
	rcpts     []string
	maxRcpts  int
	utf8      bool // MAIL FROM had SMTPUTF8 (only the Received field tells)
}

func (s *submissionServer) newSession(c *smtp.Conn) (smtp.Session, error) {
	sess := &subSession{s: s, conn: c}
	// The greeting deadline is lifted by a successful login, not by EHLO:
	// until then a client gets the greeting timeout, not 5 minutes per
	// command, to hold a connection slot (as for IMAP).
	if nc := c.Conn(); nc != nil {
		if ap, err := netip.ParseAddrPort(nc.RemoteAddr().String()); err == nil {
			sess.ip = ap.Addr().Unmap().String()
		}
	}
	return sess, nil
}

func (ss *subSession) AuthMechanisms() []string { return []string{sasl.Plain, sasl.Login} }

func (ss *subSession) Auth(mech string) (sasl.Server, error) {
	if ss.user != nil {
		return nil, &smtp.SMTPError{Code: 503, EnhancedCode: smtp.EnhancedCode{5, 5, 1}, Message: "Already authenticated"}
	}
	switch mech {
	case sasl.Plain:
		return sasl.NewPlainServer(func(identity, username, password string) error {
			if identity != "" && !strings.EqualFold(identity, username) {
				return smtp.ErrAuthFailed // no proxy authorization
			}
			return ss.login(username, password)
		}), nil
	case sasl.Login:
		return &loginServer{auth: ss.login}, nil
	}
	return nil, smtp.ErrAuthUnknownMechanism
}

func (ss *subSession) login(username, password string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	u, err := ss.s.auth.AuthenticateProtocol(ctx, "smtp", username, password, ss.ip)
	var rl *auth.RateLimitedError
	switch {
	case err == nil:
		ss.user = u
		if nc := ss.conn.Conn(); nc != nil {
			netlimit.Greeted(nc) // the pre-auth deadline ends here
		}
		ss.s.log.Info("submission login", "user", u.ID, logip.Attr("ip", ss.ip))
		return nil
	case errors.As(err, &rl):
		return errAuthRateLimit
	case errors.Is(err, auth.ErrAppPasswordRequired):
		// The account password was right, but the account has 2FA: say what to do.
		return &smtp.SMTPError{Code: 535, EnhancedCode: smtp.EnhancedCode{5, 7, 8}, Message: auth.AppPasswordRequiredMessage}
	case errors.Is(err, auth.ErrInvalidCredentials):
		ss.authFails++
		// Tarpit: slows down guessing on one connection; the persistent
		// per-client/per-account limits live in auth.
		time.Sleep(time.Duration(min(ss.authFails, 5)) * time.Second)
		if ss.authFails >= 5 {
			go func() { time.Sleep(100 * time.Millisecond); ss.conn.Close() }()
		}
		// The same text for every failure, v2 accounts included.
		return &smtp.SMTPError{Code: 535, EnhancedCode: smtp.EnhancedCode{5, 7, 8}, Message: auth.InvalidCredentialsMessage}
	default:
		ss.s.log.Error("submission auth error", "err", err)
		return errAuthTemp
	}
}

// checkAuth runs before every MAIL, RCPT and DATA: the login must still be
// valid (Store.AuthState), as for IMAP and DAV. The auth epoch moves on a
// password change, a reset by someone else and app-password revocation; an
// account that is suspended, deleted or must change its password is not
// active. Otherwise the connection is answered with errAuthExpired and
// closed, so a session made before the change cannot keep sending. data is
// DATA's message: it is read to its end first, since the reply follows it.
func (ss *subSession) checkAuth(data io.Reader) error {
	if ss.user == nil {
		return errAuthRequired
	}
	if ss.revoked {
		return errAuthExpired
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	epoch, active, err := ss.s.st.AuthState(ctx, ss.user.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return errTempFailure
	}
	if err == nil && active && epoch == ss.user.AuthEpoch {
		return nil
	}
	ss.revoked = true
	if data != nil {
		_, _ = io.Copy(io.Discard, data)
	}
	ss.s.log.Info("submission: closing session after a credential change", "user", ss.user.ID, logip.Attr("ip", ss.ip))
	go func() { time.Sleep(100 * time.Millisecond); ss.conn.Close() }()
	return errAuthExpired
}

func (ss *subSession) Reset() {
	ss.from, ss.rcpts, ss.utf8 = "", nil, false
}

func (ss *subSession) Logout() error { return nil }

func (ss *subSession) Mail(from string, opts *smtp.MailOptions) error {
	if err := ss.checkAuth(nil); err != nil {
		return err
	}
	ss.Reset()
	if from == "" {
		return errNullSender
	}
	addr, err := normalizeAddr(from)
	if err != nil {
		return errBadAddress
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ok, err := ss.s.st.CanSendAs(ctx, ss.user.ID, addr)
	if err != nil {
		return errTempFailure
	}
	if !ok {
		ss.s.log.Info("submission sender refused", "user", ss.user.ID, "from", addr, logip.Attr("ip", ss.ip))
		return errSenderDenied
	}
	if opts != nil && opts.Size > 0 && ss.s.maxSize > 0 && opts.Size > ss.s.maxSize {
		return errSizeExceeded
	}
	lim, err := ss.s.st.UserLimits(ctx, ss.user.ID)
	if err != nil {
		return errTempFailure
	}
	ss.maxRcpts = ss.s.q.opts.SubmissionMaxRcpts
	if lim.MaxRcpts != store.Unlimited && int(lim.MaxRcpts) < ss.maxRcpts {
		ss.maxRcpts = int(lim.MaxRcpts)
	}
	ss.from = addr
	ss.utf8 = opts != nil && opts.UTF8
	return nil
}

func (ss *subSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	if err := ss.checkAuth(nil); err != nil {
		return err
	}
	if ss.from == "" {
		return errNeedMail
	}
	addr, err := normalizeAddr(to)
	if err != nil {
		return errBadAddress
	}
	if len(ss.rcpts) >= ss.maxRcpts {
		return errTooManyRcpts
	}
	ss.rcpts = append(ss.rcpts, addr)
	return nil
}

func (ss *subSession) Data(r io.Reader) error {
	defer io.Copy(io.Discard, r) // go-smtp requires the data to be consumed
	if err := ss.checkAuth(r); err != nil {
		return err
	}
	if ss.from == "" || len(ss.rcpts) == 0 {
		return errNeedMail
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	prep, err := ss.s.st.PrepareMessage(ctx, io.MultiReader(strings.NewReader(submissionReceived(ss.s.q.opts.Hostname, ss.s.q.now(), ss.utf8)), r))
	if errors.Is(err, store.ErrTooLarge) {
		return errSizeExceeded
	} else if err != nil {
		ss.s.log.Error("submission: staging failed", "err", err)
		return errTempFailure
	}
	defer prep.Close()
	rec, err := ss.s.out.Submit(ctx, submit.Submission{Kind: submit.KindUser, UserID: ss.user.ID, MailFrom: ss.from,
		Rcpts: ss.rcpts, Message: prep, Source: "smtp"})
	if err != nil {
		return submitErrorToSMTP(err)
	}
	ss.s.log.Info("submission accepted", "user", ss.user.ID, "queue_id", rec.ID, "rcpts", len(ss.rcpts), "size", prep.Size,
		"skipped", rec.Skipped, "undeliverable", rec.Undeliverable)
	msg := fmt.Sprintf("Queued as %d", rec.ID)
	// Bulk mail (sending pools): the sender learns which recipients were
	// left out and why; per-recipient codes are not possible after DATA.
	if rec.Skipped > 0 {
		msg += fmt.Sprintf("; %d recipient(s) skipped: unsubscribed from your mail", rec.Skipped)
	}
	if rec.Undeliverable > 0 {
		msg += fmt.Sprintf("; %d recipient(s) skipped: undeliverable (earlier permanent bounce)", rec.Undeliverable)
	}
	return &smtp.SMTPError{Code: 250, EnhancedCode: smtp.EnhancedCode{2, 0, 0}, Message: msg}
}

// submissionReceived is the trace field of an authenticated submission
// (RFC 5321 4.4, RFC 6409). It deliberately has no "from" clause: neither
// the client's address nor its host name or HELO goes into a message the
// user sends (privacy). The id is random and tied to nothing stored. An
// SMTPUTF8 session is "UTF8SMTPSA" (RFC 6531 3.7.3).
func submissionReceived(hostname string, now time.Time, utf8 bool) string {
	var id [6]byte
	_, _ = rand.Read(id[:])
	if hostname == "" {
		hostname = "localhost"
	}
	proto := "ESMTPSA"
	if utf8 {
		proto = "UTF8SMTPSA"
	}
	return "Received: by " + hostname + " (Uplance Mail) with " + proto + " id " + hex.EncodeToString(id[:]) + ";\r\n\t" +
		now.Format(time.RFC1123Z) + "\r\n"
}

func submitErrorToSMTP(err error) error {
	var lim *submit.LimitError
	var rcpt *submit.RecipientError
	var spam *SpamError
	switch {
	case errors.As(err, &spam):
		return &smtp.SMTPError{Code: 554, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: spam.Message}
	case errors.As(err, &lim):
		if lim.Limit == "recipients" {
			return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 5, 3}, Message: fmt.Sprintf("Too many recipients (max %d)", lim.Max)}
		}
		if lim.RetryAfter == 0 {
			return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: fmt.Sprintf("Sending limit exceeded (%d per %s)", lim.Max, lim.Limit)}
		}
		return &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 7, 1}, Message: fmt.Sprintf("Sending limit reached (%d per %s), try later", lim.Max, lim.Limit)}
	case errors.As(err, &rcpt):
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "Recipient " + rcpt.Rcpt + ": " + rcpt.Reason}
	case errors.Is(err, submit.ErrSenderRefused):
		return errFromDenied
	case errors.Is(err, submit.ErrNoRecipients):
		return errNeedMail
	case errors.Is(err, store.ErrTooLarge):
		return errSizeExceeded
	}
	return errTempFailure
}

// loginServer implements the (obsolete but widely used) LOGIN mechanism.
type loginServer struct {
	step int
	user string
	auth func(user, pass string) error
}

func (l *loginServer) Next(resp []byte) ([]byte, bool, error) {
	switch l.step {
	case 0:
		if len(resp) > 0 { // initial response carries the user name
			l.user, l.step = string(resp), 2
			return []byte("Password:"), false, nil
		}
		l.step = 1
		return []byte("Username:"), false, nil
	case 1:
		l.user, l.step = string(resp), 2
		return []byte("Password:"), false, nil
	case 2:
		l.step = 3
		return nil, true, l.auth(l.user, string(resp))
	}
	return nil, false, errors.New("unexpected response")
}
