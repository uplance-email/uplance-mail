package imap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-sasl"

	"uplancemail/internal/app"
	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/events"
	"uplancemail/internal/keyring"
	"uplancemail/internal/logip"
	"uplancemail/internal/netlimit"
	"uplancemail/internal/store"
	"uplancemail/internal/third_party/goimap/imapserver"
)

const delim = rune('/') // store.Delimiter

// opTimeout bounds every store operation of one command.
const opTimeout = 2 * time.Minute

// session is one IMAP connection. imapserver calls it from the connection's
// goroutine only (IDLE runs in a helper goroutine while the reader waits for
// DONE, never concurrently with another command), so it needs no locking.
type session struct {
	a    *app.App
	conn *imapserver.Conn
	ip   string

	user    *store.User    // AuthEpoch as of login
	kr      *crypt.Keyring // unlocked at login for a keyed account (docs/E2EE.md); nil = plaintext mailbox
	sel     *selected      // nil unless a mailbox is selected
	revoked atomic.Bool    // credentials changed; BYE was sent
}

var (
	_ imapserver.SessionIMAP4rev2      = (*session)(nil)
	_ imapserver.SessionSASL           = (*session)(nil)
	_ imapserver.SessionAppendLimit    = (*session)(nil)
	_ imapserver.SessionUnauthenticate = (*session)(nil)
)

func newSession(a *app.App, c *imapserver.Conn) *session {
	ip := ""
	if addr := c.NetConn().RemoteAddr(); addr != nil {
		ip = addr.String()
		if h, _, err := net.SplitHostPort(ip); err == nil {
			ip = h
		}
	}
	return &session{a: a, conn: c, ip: ip}
}

// ctx starts a command. Once logged in, every command first checks that the
// credentials still hold (see authValid); if not, the connection gets a BYE
// and the command runs with a cancelled context, so it changes nothing. The
// context carries the session's keyring, so the store decrypts sealed mail.
func (s *session) ctx() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(crypt.WithKeyring(context.Background(), s.kr), opTimeout)
	if !s.authValid() {
		s.revoke()
		cancel()
	}
	return ctx, cancel
}

// authRecheck is how often an idling connection re-checks its credentials.
var authRecheck = 30 * time.Second

// authValid reports whether the logged-in user is still active with the auth
// epoch seen at login. The epoch moves on password changes and resets,
// app-password revocation and suspension; a deleted user is invalid too.
func (s *session) authValid() bool { return s.authValidFor(s.user) }

// authValidFor is authValid for a given user, so the IDLE watcher never
// reads s.user, which the command goroutine may clear (UNAUTHENTICATE).
func (s *session) authValidFor(u *store.User) bool {
	if u == nil {
		return true
	}
	if s.revoked.Load() {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	epoch, active, err := s.a.Store.AuthState(ctx, u.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return true // transient: the command's own store calls report it
	}
	return err == nil && active && epoch == u.AuthEpoch
}

// revoke ends a connection whose credentials are no longer valid.
func (s *session) revoke() { s.revokeFor(s.user) }

func (s *session) revokeFor(u *store.User) {
	if s.revoked.Swap(true) {
		return
	}
	s.a.Log.Info("imap: closing session after a credential change", "user", u.ID, logip.Attr("ip", s.ip))
	_ = s.conn.Bye("Your credentials changed, please log in again")
}

// watchAuth ends an IDLE connection of user u when its credentials stop
// being valid. It runs in its own goroutine, outside the server's recover.
func (s *session) watchAuth(u *store.User, stop, done <-chan struct{}) {
	defer func() {
		if r := recover(); r != nil {
			s.a.Log.Error("imap: credential watcher panic", "panic", r)
		}
	}()
	t := time.NewTicker(authRecheck)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-done:
			return
		case <-t.C:
			if !s.authValidFor(u) {
				s.revokeFor(u)
				return
			}
		}
	}
}

func (s *session) Close() error {
	if s.sel != nil {
		s.sel.close()
		s.sel = nil
	}
	return nil
}

// ---------------------------------------------------------------- errors

func imapErr(typ imap.StatusResponseType, code imap.ResponseCode, text string) *imap.Error {
	return &imap.Error{Type: typ, Code: code, Text: text}
}

func no(code imap.ResponseCode, text string) error {
	return imapErr(imap.StatusResponseTypeNo, code, text)
}

// codeUseAttr is RFC 6154's response code for CREATE (USE ...) failures.
const codeUseAttr imap.ResponseCode = "USEATTR"

var (
	errNoMailbox   = no(imap.ResponseCodeNonExistent, "No such mailbox")
	errTryCreate   = no(imap.ResponseCodeTryCreate, "No such mailbox")
	errReadOnly    = no(imap.ResponseCodeCannot, "Mailbox is read-only")
	errOverQuota   = no(imap.ResponseCodeOverQuota, "Quota exceeded")
	errTooBig      = no(imap.ResponseCodeTooBig, "Message too large")
	errUnavailable = no(imap.ResponseCodeUnavailable, "Temporary failure, try again")
)

// storeErr maps store sentinels to IMAP responses. Anything unexpected is
// returned as is and becomes "NO [SERVERBUG]" (and is logged by imapserver).
func storeErr(err error) error {
	var ie *imap.Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ie):
		return err
	case errors.Is(err, store.ErrNotFound):
		return errNoMailbox
	case errors.Is(err, store.ErrExists):
		return no(imap.ResponseCodeAlreadyExists, "Mailbox already exists")
	case errors.Is(err, store.ErrQuotaExceeded):
		return errOverQuota
	case errors.Is(err, store.ErrTooLarge):
		return errTooBig
	case errors.Is(err, store.ErrMailboxLimit):
		return no(imap.ResponseCodeLimit, "Too many mailboxes")
	case errors.Is(err, store.ErrInvalid):
		msg := err.Error()
		if i := strings.Index(msg, ": "); i >= 0 {
			msg = msg[i+2:]
		}
		return no(imap.ResponseCodeCannot, msg)
	case errors.Is(err, context.DeadlineExceeded):
		return errUnavailable
	}
	return err
}

// ---------------------------------------------------------------- authentication

func (s *session) Login(username, password string) error {
	ctx, cancel := s.ctx()
	defer cancel()
	u, err := s.a.Auth.AuthenticateProtocol(ctx, "imap", username, password, s.ip)
	var rl *auth.RateLimitedError
	switch {
	case err == nil:
		kr, err := s.a.Keys.Protocol(ctx, u, password)
		if errors.Is(err, keyring.ErrNoSlot) {
			// Keys exist, but this secret opens none of them: typically an
			// app password made before encryption was turned on.
			return no(imap.ResponseCodeAuthenticationFailed, errNoSlotText)
		} else if err != nil {
			s.a.Log.Error("imap: unlock", "user", u.ID, "err", err)
			return errUnavailable
		}
		s.user, s.kr = u, kr
		netlimit.Greeted(s.conn.NetConn()) // the pre-auth deadline ends here
		return nil
	case errors.As(err, &rl):
		return no(imap.ResponseCodeUnavailable, "Too many failed login attempts, try again later")
	case errors.Is(err, auth.ErrAppPasswordRequired):
		// The account password was right, but the account has 2FA: say what to do.
		return no(imap.ResponseCodeAuthenticationFailed, auth.AppPasswordRequiredMessage)
	case errors.Is(err, auth.ErrInvalidCredentials):
		// Slow down online guessing a little more than the persistent limits
		// do. The text is the same for every failure (v2 accounts included).
		time.Sleep(time.Second)
		return no(imap.ResponseCodeAuthenticationFailed, auth.InvalidCredentialsMessage)
	}
	s.a.Log.Error("imap: login", "err", err)
	return errUnavailable
}

// errNoSlotText answers a login whose secret is right but cannot unlock the
// mailbox.
const errNoSlotText = "This app password was created before encryption was turned on. Create a new app password."

func (s *session) AuthenticateMechanisms() []string { return []string{"PLAIN", "LOGIN"} }

func (s *session) Authenticate(mech string) (sasl.Server, error) {
	switch strings.ToUpper(mech) {
	case "PLAIN":
		return sasl.NewPlainServer(func(identity, username, password string) error {
			if identity != "" && !strings.EqualFold(identity, username) {
				return no(imap.ResponseCodeAuthorizationFailed, "SASL identity not supported")
			}
			return s.Login(username, password)
		}), nil
	case "LOGIN":
		return &loginServer{login: s.Login}, nil
	}
	return nil, no("", "SASL mechanism not supported")
}

// loginServer is the obsolete but still common SASL LOGIN mechanism
// (Outlook, some phones): two challenges, "Username:" and "Password:".
type loginServer struct {
	login    func(user, pass string) error
	step     int
	username string
}

func (l *loginServer) Next(response []byte) (challenge []byte, done bool, err error) {
	switch l.step {
	case 0:
		l.step = 1
		if len(response) == 0 { // no initial response
			return []byte("Username:"), false, nil
		}
		fallthrough
	case 1:
		l.username = string(response)
		l.step = 2
		return []byte("Password:"), false, nil
	case 2:
		l.step = 3
		return nil, true, l.login(l.username, string(response))
	}
	return nil, false, errors.New("unexpected SASL LOGIN response")
}

func (s *session) Unauthenticate() error {
	s.Close()
	s.user, s.kr = nil, nil
	return nil
}

func (s *session) AppendLimit() uint32 {
	n := s.a.Cfg.MaxMessageBytes
	if n <= 0 || n > 0xffffffff {
		return 0xffffffff
	}
	return uint32(n)
}

// ---------------------------------------------------------------- mailboxes

func (s *session) Namespace() (*imap.NamespaceData, error) {
	return &imap.NamespaceData{Personal: []imap.NamespaceDescriptor{{Prefix: "", Delim: delim}}}, nil
}

func (s *session) mailbox(ctx context.Context, name string) (*store.Mailbox, error) {
	mb, err := s.a.Store.MailboxByName(ctx, s.user.ID, name)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errNoMailbox
	}
	return mb, err
}

var specialAttrs = map[string]imap.MailboxAttr{
	store.SpecialSent:    imap.MailboxAttrSent,
	store.SpecialDrafts:  imap.MailboxAttrDrafts,
	store.SpecialJunk:    imap.MailboxAttrJunk,
	store.SpecialTrash:   imap.MailboxAttrTrash,
	store.SpecialArchive: imap.MailboxAttrArchive,
}

func specialFromAttr(attr imap.MailboxAttr) string {
	for role, a := range specialAttrs {
		if strings.EqualFold(string(a), string(attr)) {
			return role
		}
	}
	return ""
}

// createParents makes the missing ancestors of name ("a/b/c" -> "a", "a/b").
func (s *session) createParents(ctx context.Context, name string) error {
	parts := strings.Split(name, store.Delimiter)
	for i := 1; i < len(parts); i++ {
		_, err := s.a.Store.CreateMailbox(ctx, s.user.ID, strings.Join(parts[:i], store.Delimiter), "")
		if err != nil && !errors.Is(err, store.ErrExists) {
			return err
		}
	}
	return nil
}

func (s *session) Create(name string, options *imap.CreateOptions) error {
	ctx, cancel := s.ctx()
	defer cancel()
	name = strings.TrimSuffix(name, store.Delimiter)
	canon, err := store.CanonicalMailboxName(name)
	if err != nil {
		return storeErr(err)
	}
	if canon == "INBOX" {
		return no(imap.ResponseCodeAlreadyExists, "INBOX already exists")
	}
	role := ""
	if options != nil {
		if len(options.SpecialUse) > 1 {
			return no(codeUseAttr, "Only one special-use attribute per mailbox")
		}
		for _, attr := range options.SpecialUse {
			if role = specialFromAttr(attr); role == "" {
				return no(codeUseAttr, "Unsupported special-use attribute")
			}
			if _, err := s.a.Store.MailboxBySpecialUse(ctx, s.user.ID, role); err == nil {
				return no(codeUseAttr, "A mailbox with that special use already exists")
			}
		}
	}
	if err := s.createParents(ctx, canon); err != nil {
		return storeErr(err)
	}
	_, err = s.a.Store.CreateMailbox(ctx, s.user.ID, canon, role)
	return storeErr(err)
}

func (s *session) Delete(name string) error {
	ctx, cancel := s.ctx()
	defer cancel()
	mb, err := s.mailbox(ctx, name)
	if err != nil {
		return err
	}
	if mb.SpecialUse != "" {
		return no(imap.ResponseCodeCannot, "Special-use mailboxes cannot be deleted")
	}
	return storeErr(s.a.Store.DeleteMailbox(ctx, s.user.ID, mb.ID))
}

func (s *session) Rename(oldName, newName string, _ *imap.RenameOptions) error {
	ctx, cancel := s.ctx()
	defer cancel()
	mb, err := s.mailbox(ctx, oldName)
	if err != nil {
		return err
	}
	newName = strings.TrimSuffix(newName, store.Delimiter)
	canon, err := store.CanonicalMailboxName(newName)
	if err != nil {
		return storeErr(err)
	}
	if _, err := s.a.Store.MailboxByName(ctx, s.user.ID, canon); err == nil {
		return no(imap.ResponseCodeAlreadyExists, "Mailbox already exists")
	}
	if err := s.createParents(ctx, canon); err != nil {
		return storeErr(err)
	}
	if mb.SpecialUse == store.SpecialInbox {
		// RFC 3501 6.3.5: renaming INBOX moves its messages into a new
		// mailbox and leaves INBOX empty.
		dst, err := s.a.Store.CreateMailbox(ctx, s.user.ID, canon, "")
		if err != nil {
			return storeErr(err)
		}
		_, err = s.a.Store.MoveMessages(ctx, mb.ID, store.UIDSel{All: true}, dst.ID)
		return storeErr(err)
	}
	return storeErr(s.a.Store.RenameMailbox(ctx, s.user.ID, mb.ID, canon))
}

func (s *session) setSubscribed(name string, on bool) error {
	ctx, cancel := s.ctx()
	defer cancel()
	mb, err := s.mailbox(ctx, name)
	if err != nil {
		return err
	}
	return storeErr(s.a.Store.SetMailboxSubscribed(ctx, s.user.ID, mb.ID, on))
}

func (s *session) Subscribe(name string) error   { return s.setSubscribed(name, true) }
func (s *session) Unsubscribe(name string) error { return s.setSubscribed(name, false) }

// listEntry is a mailbox as LIST sees it; mb is nil for a missing parent of
// an existing mailbox (shown as \Noselect / \NonExistent).
type listEntry struct {
	name        string
	mb          *store.Mailbox
	hasChildren bool
	subChild    bool // some descendant is subscribed
}

func (s *session) List(w *imapserver.ListWriter, ref string, patterns []string, options *imap.ListOptions) error {
	ctx, cancel := s.ctx()
	defer cancel()
	if options == nil {
		options = &imap.ListOptions{}
	}
	if len(patterns) == 0 || (len(patterns) == 1 && patterns[0] == "") {
		// Hierarchy delimiter discovery: LIST "" "".
		if len(patterns) == 1 {
			return w.WriteList(&imap.ListData{Attrs: []imap.MailboxAttr{imap.MailboxAttrNoSelect}, Delim: delim, Mailbox: ""})
		}
		return nil
	}
	mbs, err := s.a.Store.ListMailboxes(ctx, s.user.ID)
	if err != nil {
		return err
	}
	entries := map[string]*listEntry{}
	var order []string
	get := func(name string) *listEntry {
		e := entries[name]
		if e == nil {
			e = &listEntry{name: name}
			entries[name] = e
			order = append(order, name)
		}
		return e
	}
	for _, mb := range mbs {
		get(mb.Name).mb = mb
	}
	for _, mb := range mbs {
		parts := strings.Split(mb.Name, store.Delimiter)
		for i := 1; i < len(parts); i++ {
			p := get(strings.Join(parts[:i], store.Delimiter))
			p.hasChildren = true
			if mb.Subscribed {
				p.subChild = true
			}
		}
	}
	// INBOX and special-use mailboxes first (store order), then by name.
	rank := func(name string) int {
		if e := entries[name]; e.mb != nil {
			for i, mb := range mbs {
				if mb == e.mb && mb.SpecialUse != "" {
					return i
				}
			}
		}
		return len(mbs)
	}
	sort.SliceStable(order, func(i, j int) bool {
		ri, rj := rank(order[i]), rank(order[j])
		if ri != rj {
			return ri < rj
		}
		return strings.ToLower(order[i]) < strings.ToLower(order[j])
	})

	match := func(name string) bool {
		for _, p := range patterns {
			if imapserver.MatchList(name, delim, canonPattern(ref), canonPattern(p)) {
				return true
			}
		}
		return false
	}
	for _, name := range order {
		e := entries[name]
		if !match(name) {
			continue
		}
		var attrs []imap.MailboxAttr
		subscribed := e.mb != nil && e.mb.Subscribed
		if options.SelectSubscribed && !subscribed {
			if !(options.SelectRecursiveMatch && e.subChild) {
				continue
			}
		}
		if options.SelectSpecialUse && (e.mb == nil || specialAttrs[e.mb.SpecialUse] == "") {
			continue
		}
		if e.mb == nil {
			if options.SelectSubscribed || options.ReturnSubscribed || options.SelectSpecialUse {
				attrs = append(attrs, imap.MailboxAttrNonExistent)
			} else {
				attrs = append(attrs, imap.MailboxAttrNoSelect)
			}
		}
		if e.hasChildren {
			attrs = append(attrs, imap.MailboxAttrHasChildren)
		} else {
			attrs = append(attrs, imap.MailboxAttrHasNoChildren)
		}
		if e.mb != nil {
			if a := specialAttrs[e.mb.SpecialUse]; a != "" {
				attrs = append(attrs, a)
			}
		}
		if subscribed && (options.SelectSubscribed || options.ReturnSubscribed) {
			attrs = append(attrs, imap.MailboxAttrSubscribed)
		}
		data := &imap.ListData{Attrs: attrs, Delim: delim, Mailbox: name}
		if options.SelectSubscribed && options.SelectRecursiveMatch && e.subChild && !subscribed {
			data.ChildInfo = &imap.ListDataChildInfo{Subscribed: true}
		}
		if options.ReturnStatus != nil && e.mb != nil {
			if data.Status, err = s.status(ctx, e.mb, options.ReturnStatus); err != nil {
				return err
			}
		}
		if err := w.WriteList(data); err != nil {
			return err
		}
	}
	return nil
}

// canonPattern makes the INBOX prefix of a LIST pattern case-insensitive.
func canonPattern(p string) string {
	first, rest, ok := strings.Cut(p, store.Delimiter)
	if strings.EqualFold(first, "INBOX") {
		if ok {
			return "INBOX" + store.Delimiter + rest
		}
		return "INBOX"
	}
	return p
}

func (s *session) Status(name string, options *imap.StatusOptions) (*imap.StatusData, error) {
	ctx, cancel := s.ctx()
	defer cancel()
	mb, err := s.mailbox(ctx, name)
	if err != nil {
		return nil, err
	}
	return s.status(ctx, mb, options)
}

func (s *session) status(ctx context.Context, mb *store.Mailbox, options *imap.StatusOptions) (*imap.StatusData, error) {
	data := &imap.StatusData{Mailbox: mb.Name, UIDNext: imap.UID(mb.UIDNext), UIDValidity: mb.UIDValidity}
	u32 := func(n int) *uint32 { v := uint32(n); return &v }
	data.NumMessages = u32(mb.Total)
	data.NumUnseen = u32(mb.Unseen)
	data.NumRecent = u32(0)
	if options.NumDeleted || options.Size || options.DeletedStorage {
		var deleted, delSize, size int64
		err := s.a.Store.Reader().QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE flags & ? <> 0),
				coalesce(sum(size) FILTER (WHERE flags & ? <> 0), 0), coalesce(sum(size), 0)
			FROM messages WHERE mailbox_id = ?`, store.FlagDeleted, store.FlagDeleted, mb.ID).Scan(&deleted, &delSize, &size)
		if err != nil {
			return nil, err
		}
		data.NumDeleted = u32(int(deleted))
		data.DeletedStorage = &delSize
		data.Size = &size
	}
	if options.AppendLimit {
		v := s.AppendLimit()
		data.AppendLimit = &v
	}
	data.HighestModSeq = mb.HighestModSeq
	return data, nil
}

// ---------------------------------------------------------------- append

func (s *session) Append(name string, r imap.LiteralReader, options *imap.AppendOptions) (*imap.AppendData, error) {
	ctx, cancel := s.ctx()
	defer cancel()
	mb, err := s.a.Store.MailboxByName(ctx, s.user.ID, name)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errTryCreate
	} else if err != nil {
		return nil, err
	}
	p := store.AppendParams{MailboxID: mb.ID}
	if options != nil {
		if p.Flags, p.Keywords, err = toStoreFlags(options.Flags); err != nil {
			return nil, err
		}
		p.InternalDate = options.Time
	}
	if p.InternalDate.IsZero() {
		p.InternalDate = time.Now()
	}
	// Fail early instead of staging a large literal for an account at quota.
	if u, err := s.a.Store.UserByID(ctx, s.user.ID); err == nil && u.QuotaBytes > 0 && u.UsedBytes+r.Size() > u.QuotaBytes {
		return nil, errOverQuota
	}
	m, err := s.a.Store.AppendRaw(ctx, p, r)
	if err != nil {
		return nil, storeErr(err)
	}
	if s.sel != nil && s.sel.mb.ID == mb.ID {
		s.sel.dirty = true
	}
	return &imap.AppendData{UID: imap.UID(m.UID), UIDValidity: mb.UIDValidity}, nil
}

// ---------------------------------------------------------------- select

func (s *session) Select(name string, options *imap.SelectOptions) (*imap.SelectData, error) {
	ctx, cancel := s.ctx()
	defer cancel()
	if s.sel != nil {
		s.sel.close()
		s.sel = nil
	}
	// Subscribe first so nothing committed after the snapshot is missed.
	sub := s.a.Bus.Subscribe(s.user.ID, 256)
	mb, err := s.mailbox(ctx, name)
	if err != nil {
		sub.Close()
		return nil, err
	}
	uids, err := s.a.Store.ListUIDs(ctx, mb.ID)
	if err != nil {
		sub.Close()
		return nil, err
	}
	readOnly := options != nil && options.ReadOnly
	s.sel = &selected{s: s, mb: mb, sub: sub, uids: uids, modseq: mb.HighestModSeq, reported: mb.HighestModSeq,
		readOnly: readOnly, own: map[uint64]bool{}}

	data := &imap.SelectData{
		Flags:          mailboxFlags,
		PermanentFlags: permanentFlags,
		NumMessages:    uint32(len(uids)),
		UIDNext:        imap.UID(mb.UIDNext),
		UIDValidity:    mb.UIDValidity,
		HighestModSeq:  mb.HighestModSeq,
	}
	if readOnly {
		data.PermanentFlags = []imap.Flag{}
	}
	if mb.Unseen > 0 {
		var first uint32
		err := s.a.Store.Reader().QueryRowContext(ctx, `SELECT coalesce(min(uid), 0) FROM messages
			WHERE mailbox_id = ? AND flags & ? = 0`, mb.ID, store.FlagSeen).Scan(&first)
		if err == nil && first != 0 {
			if i, ok := s.sel.index(first); ok {
				data.FirstUnseenSeqNum = uint32(i + 1)
			}
		}
	}
	if s.conn.EnabledCaps().Has(imap.CapIMAP4rev2) {
		attrs := []imap.MailboxAttr{}
		if a := specialAttrs[mb.SpecialUse]; a != "" {
			attrs = append(attrs, a)
		}
		data.List = &imap.ListData{Attrs: attrs, Delim: delim, Mailbox: mb.Name}
	}
	return data, nil
}

func (s *session) Unselect() error {
	if s.sel != nil {
		s.sel.close()
		s.sel = nil
	}
	return nil
}

func (s *session) Poll(w *imapserver.UpdateWriter, allowExpunge bool) error {
	// Runs after every command (NOOP included), so even commands that never
	// touch the store notice a credential change.
	if !s.authValid() {
		s.revoke()
		return nil
	}
	if s.sel == nil {
		return nil
	}
	return s.sel.poll(w, allowExpunge)
}

func (s *session) Idle(w *imapserver.UpdateWriter, stop <-chan struct{}) error {
	if !s.authValid() {
		s.revoke()
		return nil
	}
	// The watcher gets the user, and IDLE returns only once it has exited,
	// so it never overlaps a later command.
	u := s.user
	done, exited := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(exited)
		s.watchAuth(u, stop, done)
	}()
	defer func() {
		close(done)
		<-exited
	}()
	if s.sel == nil {
		<-stop
		return nil
	}
	return s.sel.idle(w, stop)
}

// errSelectedGone ends a session whose selected mailbox was deleted.
var errSelectedGone = fmt.Errorf("imap: selected mailbox was deleted: %w", net.ErrClosed)

// relevant reports whether a bus event concerns the selected mailbox.
func relevant(ev events.Event, mailboxID int64) bool {
	return ev.MailboxID == mailboxID
}
