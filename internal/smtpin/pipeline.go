// Package smtpin is the inbound (MX) SMTP server: it accepts mail for local
// recipients, runs it through an ordered chain of checks and hands it to
// internal/delivery.
//
// The core contains the chain but no checks. SPF, DKIM, DMARC, DNSBL,
// greylisting, spam and virus scanning live in internal/inbound: each check
// implements Check plus one or more of the *Checker stage interfaces and is
// registered with Pipeline.Add (app.App.Inbound) from that module's Init.
//
// What a check can do: let the transaction continue, reject it (5xx),
// defer it (4xx), pass results to later checks (Session.Set/SetConn), add or
// remove header fields of the stored message and set the spam verdict that
// decides between INBOX and Junk.
package smtpin

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-message/textproto"
	"github.com/emersion/go-smtp"

	"uplancemail/internal/delivery"
	"uplancemail/internal/events"
)

// Action is what a check wants to happen to the transaction.
type Action int

const (
	ActionContinue Action = iota // no objection; run the next check
	ActionReject                 // permanent failure (5xx); stop
	ActionTempFail               // transient failure (4xx); stop, sender retries
)

// Decision is the result of one check. Use Continue, Reject and TempFail.
type Decision struct {
	Action   Action
	Code     int               // SMTP reply code, e.g. 550
	Enhanced smtp.EnhancedCode // e.g. {5, 7, 1}
	Message  string            // human-readable, shown to the sending server
}

// Continue lets the transaction proceed.
func Continue() Decision { return Decision{} }

// Reject fails the command permanently, e.g. Reject(550, smtp.EnhancedCode{5, 7, 1}, "blocked").
func Reject(code int, enhanced smtp.EnhancedCode, msg string) Decision {
	return Decision{Action: ActionReject, Code: code, Enhanced: enhanced, Message: msg}
}

// TempFail asks the sender to retry later, e.g. TempFail(451, smtp.EnhancedCode{4, 7, 1}, "greylisted").
func TempFail(code int, enhanced smtp.EnhancedCode, msg string) Decision {
	return Decision{Action: ActionTempFail, Code: code, Enhanced: enhanced, Message: msg}
}

func (d Decision) err() error {
	if d.Action == ActionContinue {
		return nil
	}
	code, enh := d.Code, d.Enhanced
	if d.Action == ActionReject && (code < 500 || code > 599) {
		code, enh = 550, smtp.EnhancedCode{5, 7, 1}
	}
	if d.Action == ActionTempFail && (code < 400 || code > 499) {
		code, enh = 451, smtp.EnhancedCode{4, 7, 1}
	}
	msg := d.Message
	if msg == "" {
		msg = "Rejected by policy"
	}
	return &smtp.SMTPError{Code: code, EnhancedCode: enh, Message: msg}
}

// Session is the state of one SMTP connection/transaction as seen by checks.
// Checks run sequentially per session, so no locking is needed.
type Session struct {
	ID         string               // short random id, also in the Received header and logs
	RemoteAddr net.Addr             //
	RemoteIP   netip.Addr           // zero value if the peer is not an IP endpoint
	HELO       string               // argument of HELO/EHLO
	TLS        *tls.ConnectionState // nil on a plaintext connection
	// MailFrom is the envelope sender as received; "" for the null sender
	// (bounces). It may be internationalized (RFC 6531): a UTF-8 local part
	// and/or a U-label domain. Compare and look up with
	// store.ASCIIDomainAddress / store.SplitAddress, which give the A-label.
	MailFrom string
	UTF8     bool        // MAIL FROM had SMTPUTF8 (RFC 6531)
	Rcpts    []Recipient // accepted recipients so far
	// Auth is the sender verdict the checks reach (SPF at MAIL FROM, DMARC
	// at DATA). Cleared at every MAIL FROM; copied into delivery.Envelope.Auth.
	Auth delivery.SenderAuth

	values     map[any]any // current mail transaction
	connValues map[any]any // whole connection
}

// Recipient is an accepted RCPT TO with its resolved destination.
type Recipient struct {
	Address string
	Route   *delivery.Route
}

// Set stores a value for later checks/stages of the same mail transaction
// (e.g. the SPF result for DMARC). Use an unexported key type per package,
// like context keys. Values are cleared at every MAIL FROM / RSET, so a
// ConnectChecker must use SetConn instead.
func (s *Session) Set(key, value any) {
	if s.values == nil {
		s.values = map[any]any{}
	}
	s.values[key] = value
}

// SetConn stores a value for the rest of the connection (e.g. a DNSBL or
// reverse-DNS result computed at connect time). It is cleared only when the
// client restarts the session with STARTTLS.
func (s *Session) SetConn(key, value any) {
	if s.connValues == nil {
		s.connValues = map[any]any{}
	}
	s.connValues[key] = value
}

// Get returns a value stored with Set or, failing that, SetConn; nil if
// there is none.
func (s *Session) Get(key any) any {
	if v, ok := s.values[key]; ok {
		return v
	}
	return s.connValues[key]
}

// SpamVerdict is the accumulated spam classification of a message.
type SpamVerdict struct {
	IsSpam  bool     // deliver to Junk instead of INBOX
	Score   float64  // sum of the scores passed to MarkSpam/AddScore
	Reasons []string // short machine-readable tags, e.g. "dmarc=fail"
}

// Message is a fully received message offered to DataCheckers.
type Message struct {
	Session *Session
	Header  textproto.Header // parsed top-level header (read-only)
	Size    int64            // bytes as received
	Spam    SpamVerdict

	open    func() (io.ReadCloser, error)
	added   bytes.Buffer // header fields to prepend
	removed []headerRemoval
}

type headerRemoval struct {
	key  string
	pred func(value string) bool
}

// Open returns the message exactly as received (before any added headers).
// It can be called repeatedly; the caller must Close the reader.
func (m *Message) Open() (io.ReadCloser, error) { return m.open() }

// AddHeader prepends a header field to the stored message (e.g.
// Authentication-Results, X-Spam-Status). Fields appear in the order added,
// above the original header. The value must already be RFC 5322 folded if it
// is long; CR/LF are stripped from key and replaced in value defensively.
func (m *Message) AddHeader(key, value string) {
	key = strings.Map(func(r rune) rune {
		if r <= ' ' || r == ':' || r >= 0x7f {
			return -1
		}
		return r
	}, key)
	if key == "" {
		return
	}
	// Keep legitimate folding (CRLF followed by whitespace), drop anything
	// that could start a new header field or end the header block.
	value = strings.ReplaceAll(value, "\r\n", "\n")
	lines := strings.Split(strings.ReplaceAll(value, "\r", "\n"), "\n")
	var b strings.Builder
	for i, l := range lines {
		if i == 0 {
			b.WriteString(strings.TrimSpace(l))
			continue
		}
		if strings.TrimSpace(l) == "" {
			continue
		}
		b.WriteString("\r\n\t" + strings.TrimSpace(l))
	}
	fmt.Fprintf(&m.added, "%s: %s\r\n", key, b.String())
}

// RemoveHeader deletes header fields named key from the stored message
// before it is filed; with a non-nil pred only the fields whose value it
// accepts. Use it to drop forged trace fields, e.g. Authentication-Results
// claiming our own authserv-id (RFC 8601 section 5). The message offered to
// later checks (Header, Open) is not affected.
func (m *Message) RemoveHeader(key string, pred func(value string) bool) {
	m.removed = append(m.removed, headerRemoval{key: key, pred: pred})
}

// stored returns the message as it will be written to the store: the fields
// added by checks, then the received message minus removed fields. prefix
// (trace fields generated by the server) goes on top.
func (m *Message) stored(prefix []byte) (io.ReadCloser, error) {
	raw, err := m.open()
	if err != nil {
		return nil, err
	}
	head := io.MultiReader(bytes.NewReader(prefix), bytes.NewReader(m.added.Bytes()))
	if len(m.removed) == 0 {
		return readCloser{io.MultiReader(head, raw), raw}, nil
	}
	br := bufio.NewReader(raw)
	hdr, err := textproto.ReadHeader(br)
	if err != nil {
		// Unparseable header block: store the message untouched.
		raw.Close()
		if raw, err = m.open(); err != nil {
			return nil, err
		}
		return readCloser{io.MultiReader(head, raw), raw}, nil
	}
	for _, rm := range m.removed {
		for f := hdr.FieldsByKey(rm.key); f.Next(); {
			if rm.pred == nil || rm.pred(f.Value()) {
				f.Del()
			}
		}
	}
	var hb bytes.Buffer
	if err := textproto.WriteHeader(&hb, hdr); err != nil {
		raw.Close()
		return nil, err
	}
	return readCloser{io.MultiReader(head, &hb, br), raw}, nil
}

type readCloser struct {
	io.Reader
	io.Closer
}

// MarkSpam flags the message as spam (delivered to Junk) and records why.
func (m *Message) MarkSpam(score float64, reason string) {
	m.Spam.IsSpam = true
	m.AddScore(score, reason)
}

// AddScore adds to the spam score without deciding; a later check (the spam
// filter) may turn the total into a verdict.
func (m *Message) AddScore(score float64, reason string) {
	m.Spam.Score += score
	if reason != "" {
		m.Spam.Reasons = append(m.Spam.Reasons, reason)
	}
}

// Check is the base of all checks. A check additionally implements any of
// ConnectChecker, MailChecker, RcptChecker and DataChecker.
//
// Checks must respect ctx (it carries the per-stage deadline) and must be
// safe for concurrent use across sessions. A check that panics causes a
// temporary failure (451), never a silent accept.
type Check interface {
	Name() string // short, unique, lowercase: "spf", "dnsbl", ...
}

// ConnectChecker runs at EHLO/HELO (again after STARTTLS), before any
// envelope command. Session.HELO, RemoteIP and TLS are set.
type ConnectChecker interface {
	CheckConnect(ctx context.Context, s *Session) Decision
}

// MailChecker runs at MAIL FROM. Session.MailFrom is set.
type MailChecker interface {
	CheckMail(ctx context.Context, s *Session) Decision
}

// RcptChecker runs at each RCPT TO, after the core verified that rcpt is a
// deliverable local address.
type RcptChecker interface {
	CheckRcpt(ctx context.Context, s *Session, rcpt Recipient) Decision
}

// DataChecker runs after the message body was received and before it is
// stored. It may add headers and set the spam verdict on m.
type DataChecker interface {
	CheckData(ctx context.Context, m *Message) Decision
}

// CloseNotifier is told exactly once when a session ends: QUIT, a dropped
// connection, a STARTTLS restart, or a rejection at the connect stage. It is
// not a stage by itself, so a check must also implement a stage interface.
type CloseNotifier interface {
	SessionClosed(s *Session)
}

// Suggested order values for Pipeline.Add. Lower runs first; checks with the
// same order run in registration order.
const (
	OrderConnection = 100 // DNSBL, connection rate limits
	OrderSPF        = 200
	OrderDKIM       = 300
	OrderDMARC      = 400 // needs SPF + DKIM results (Session.Get)
	OrderSpam       = 500 // content scoring; reads earlier results
	OrderVirus      = 600
	OrderFinal      = 900 // e.g. a check that turns Spam.Score into a verdict
)

// Pipeline is the ordered chain of checks.
type Pipeline struct {
	mu     sync.RWMutex
	checks []entry
	pub    events.Publisher // optional; receives EventTransaction
}

// EventTransaction is published (UserID 0, so it never reaches a user's
// event stream) when an inbound SMTP transaction ends with a reply: a
// rejection or deferral at any stage, or the delivery result. Data is a
// *TransactionLog. Consumers subscribe with Bus.SubscribeAll (e.g. the
// delivery log); publishing never blocks the SMTP session.
const EventTransaction events.Type = "smtpin.transaction"

// TransactionLog describes the outcome of one inbound SMTP transaction.
type TransactionLog struct {
	At        time.Time
	SessionID string
	RemoteIP  string
	HELO      string
	TLS       string // TLS version name, "" for plaintext
	MailFrom  string
	Rcpts     []string // accepted recipients (for a RCPT rejection: the refused one)
	MessageID string   // Message-ID header without brackets (data stage only)
	Size      int64

	Stage    string // "connect", "mail", "rcpt", "data", "delivery"
	Outcome  string // "delivered", "rejected", "deferred"
	Check    string // name of the refusing check, or a core reason ("relay", "recipient", "quota", ...)
	Code     int    // SMTP reply code of a refusal
	Enhanced string // e.g. "5.7.1"
	Reason   string // reply text of a refusal

	Spam        bool
	SpamScore   float64
	SpamReasons []string

	Delivered []DeliveredLog // delivery stage: one entry per local user
	Forwarded []string       // external alias targets queued for forwarding
	OverQuota []string       // recipients skipped because their mailbox is full
}

// DeliveredLog is one local delivery of an accepted message.
type DeliveredLog struct {
	Rcpt      string
	UserID    int64
	MailboxID int64 // 0 when a rule discarded the message
	Discarded bool
}

// SetPublisher installs the bus that receives EventTransaction. Call it
// before the server starts (from a module's Init).
func (p *Pipeline) SetPublisher(pub events.Publisher) {
	p.mu.Lock()
	p.pub = pub
	p.mu.Unlock()
}

func (p *Pipeline) publish(tl *TransactionLog) {
	p.mu.RLock()
	pub := p.pub
	p.mu.RUnlock()
	if pub != nil {
		pub.Publish(events.Event{Type: EventTransaction, Data: tl})
	}
}

type entry struct {
	order int
	seq   int
	check Check
}

// Add registers a check. It panics if the check implements none of the
// stage interfaces or its name is already taken (programming errors).
func (p *Pipeline) Add(order int, c Check) {
	_, a := c.(ConnectChecker)
	_, b := c.(MailChecker)
	_, d := c.(RcptChecker)
	_, e := c.(DataChecker)
	if !a && !b && !d && !e {
		panic("smtpin: check " + c.Name() + " implements no stage interface")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, x := range p.checks {
		if x.check.Name() == c.Name() {
			panic("smtpin: duplicate check name " + c.Name())
		}
	}
	p.checks = append(p.checks, entry{order: order, seq: len(p.checks), check: c})
	sort.SliceStable(p.checks, func(i, j int) bool {
		if p.checks[i].order != p.checks[j].order {
			return p.checks[i].order < p.checks[j].order
		}
		return p.checks[i].seq < p.checks[j].seq
	})
}

// Checks returns the registered checks in execution order.
func (p *Pipeline) Checks() []Check {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]Check, len(p.checks))
	for i, e := range p.checks {
		out[i] = e.check
	}
	return out
}

// run executes one stage. call returns (decision, applicable).
func (p *Pipeline) run(onPanic func(name string, v any), call func(c Check) (Decision, bool)) (d Decision, by string) {
	for _, c := range p.Checks() {
		dec, ok := safeCall(c, call, onPanic)
		if ok && dec.Action != ActionContinue {
			return dec, c.Name()
		}
	}
	return Continue(), ""
}

func safeCall(c Check, call func(c Check) (Decision, bool), onPanic func(string, any)) (d Decision, ok bool) {
	defer func() {
		if v := recover(); v != nil {
			onPanic(c.Name(), v)
			d, ok = TempFail(451, smtp.EnhancedCode{4, 3, 0}, "Temporary server error, please retry"), true
		}
	}()
	return call(c)
}
