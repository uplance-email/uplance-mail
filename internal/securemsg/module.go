// Package securemsg is password-protected mail for recipients without an
// OpenPGP key (docs/E2EE.md, stage C). The browser encrypts the message
// and its attachments with a password (OpenPGP SKESK, Argon2 S2K); the
// server stores only that ciphertext and mails each recipient a link to
// /s/<id>. The page asks for the password, decrypts in the browser and
// allows one reply, which the browser encrypts to the sender's key; the
// server files it in the sender's inbox as a sealed message.
//
// Routes:
//
//	POST   /api/secure/messages           {blob, access: {salt, kdf, hash}, expiresDays, recipients, from?, hint?}
//	GET    /api/secure/messages/{id}      the sender's view: expiry, recipients, opened/replied
//	DELETE /api/secure/messages/{id}      revoke early
//	GET    /api/secure/s/{link}           public: sender, hint, expiry, access salt/kdf, reply key
//	POST   /api/secure/s/{link}/open      public: {access} → {blob}; counts wrong attempts
//	POST   /api/secure/s/{link}/reply     public: {access, blob, encMeta, size, inReplyTo?}
//
// The password never reaches the server. To count wrong attempts anyway,
// the browser derives an access key from the password (Argon2id with a
// salt of its own, then HKDF "uplance/secure/access/v1") and the server
// keeps its SHA-256. Wrong attempts are limited per link in RAM (no client
// addresses are kept) and counted in the database; after the instance
// setting "securemsg.max_attempts" (default 5) the link is burned. The
// message, with every link, is deleted when it expires (1 to 28 days),
// when the sender revokes it, or when every link is burned. Link ids have
// 128 random bits.
package securemsg

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"uplancemail/internal/aliases"
	"uplancemail/internal/app"
	"uplancemail/internal/config"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

func init() {
	app.Register(app.Module{
		Name:       "securemsg",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			s := newService(a)
			services.Store(a, s)
			a.API.User("POST /api/secure/messages", s.create)
			a.API.User("GET /api/secure/messages/{id}", s.status)
			a.API.User("DELETE /api/secure/messages/{id}", s.revoke)
			a.API.Public("GET /api/secure/s/{link}", s.publicInfo)
			a.API.Public("POST /api/secure/s/{link}/open", s.open)
			a.API.Public("POST /api/secure/s/{link}/reply", s.reply)
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			s := For(a)
			if s == nil {
				return nil
			}
			a.Go("securemsg-sweep", func() error {
				t := time.NewTicker(10 * time.Minute)
				defer t.Stop()
				for {
					if err := s.Sweep(ctx); err != nil && ctx.Err() == nil {
						s.log.Warn("securemsg: sweep", "err", err)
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

var services sync.Map // *app.App -> *Service

// For returns the module's service of a (nil before Init).
func For(a *app.App) *Service {
	v, _ := services.Load(a)
	s, _ := v.(*Service)
	return s
}

// SettingMaxAttempts is the instance setting of wrong passwords per link
// before it is burned (1–20, default DefaultMaxAttempts).
const SettingMaxAttempts = "securemsg.max_attempts"

// Limits.
const (
	DefaultMaxAttempts = 5
	maxRecipients      = 50
	maxActivePerUser   = 200
	maxHint            = 200
	blobOverhead       = 1 << 20 // OpenPGP framing over the plaintext, generously
	maxEncMeta         = 64 << 10
	attemptsPerMinute  = 10 // password tries per link and minute, right or wrong (RAM)
	infoPerMinute      = 60 // public info requests per link and minute (RAM)
	repliesPerHour     = 5  // reply attempts per link and hour (RAM)
	orphanGrace        = time.Hour

	// maxReplyUploads caps the public reply bodies held in memory at once
	// (each up to ~4/3 of the message limit): the route needs no account.
	maxReplyUploads = 4
)

// Service is the module.
type Service struct {
	st  *store.Store
	cfg *config.Config
	out *submit.Switch
	log *slog.Logger
	dir string
	now func() time.Time

	tries   *rateWindow
	infos   *rateWindow
	replies *rateWindow
	uploads chan struct{} // semaphore: public reply bodies being read
}

func newService(a *app.App) *Service {
	return &Service{st: a.Store, cfg: a.Cfg, out: a.Outbound, log: a.Log,
		dir: filepath.Join(a.Cfg.DataDir, "securemsg"), now: time.Now,
		tries:   newRateWindow(attemptsPerMinute, time.Minute),
		infos:   newRateWindow(infoPerMinute, time.Minute),
		replies: newRateWindow(repliesPerHour, time.Hour),
		uploads: make(chan struct{}, maxReplyUploads)}
}

// KDF is the access key derivation the browser used (Argon2id).
type KDF struct {
	Alg string `json:"alg"`
	T   int    `json:"t"`
	M   int    `json:"m"` // KiB
	P   int    `json:"p"`
}

func (k KDF) valid() bool {
	return k.Alg == "argon2id" && k.T >= 1 && k.T <= 10 && k.M >= 19456 && k.M <= 262144 && k.P >= 1 && k.P <= 4
}

// Access is what the browser derived from the password at creation.
type Access struct {
	Salt []byte `json:"salt"` // base64, 16–64 bytes
	KDF  KDF    `json:"kdf"`
	Hash []byte `json:"hash"` // base64: SHA-256 of the access key
}

// Recipient of a password-protected message.
type Recipient struct {
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
}

// CreateBody is the body of POST /api/secure/messages.
type CreateBody struct {
	Blob        []byte      `json:"blob"` // base64: binary OpenPGP message, password-encrypted
	Access      Access      `json:"access"`
	ExpiresDays int         `json:"expiresDays"` // 1–28
	Recipients  []Recipient `json:"recipients"`
	From        string      `json:"from"` // an address the user may send as; "" = the account address
	FromName    string      `json:"fromName"`
	Hint        string      `json:"hint"`
	// ReplyToID, ForwardOfID: the web message ids answered or forwarded, if
	// any (aliases.CheckReplyFrom).
	ReplyToID   int64 `json:"replyToId,omitempty"`
	ForwardOfID int64 `json:"forwardOfId,omitempty"`
}

// LinkDTO is one recipient's link as the sender sees it.
type LinkDTO struct {
	Recipient string     `json:"recipient"`
	Sent      bool       `json:"sent"`
	Opened    *time.Time `json:"openedAt,omitempty"`
	Replied   *time.Time `json:"repliedAt,omitempty"`
	Burned    bool       `json:"burned"`
}

// StatusDTO is the sender's view of a message.
type StatusDTO struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	Hint      string    `json:"hint"`
	Links     []LinkDTO `json:"links"`
	Warning   string    `json:"warning,omitempty"`
}

// ---------------------------------------------------------------- ids, files

func newHexID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func newLinkID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func validLinkID(s string) bool {
	if len(s) != 22 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(b) == 16
}

func validHexID(s string) bool {
	if len(s) != 32 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
}

func (s *Service) path(file string) string { return filepath.Join(s.dir, file+".pgp") }

func (s *Service) writeFile(file string, data []byte) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, s.path(file))
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

func (s *Service) removeFile(file string) {
	if file == "" {
		return
	}
	if err := os.Remove(s.path(file)); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.log.Warn("securemsg: remove file", "err", err)
	}
}

// ---------------------------------------------------------------- checks

var errNotEncrypted = httpapi.BadRequest("not_encrypted", "The message must be an OpenPGP message encrypted with a password")

// checkPasswordMessage accepts a binary OpenPGP message of symmetric
// session key packets only, then one integrity-protected encrypted data
// packet read to its end, then nothing.
func checkPasswordMessage(r io.Reader) error {
	keys, data := 0, false
	for {
		p, err := packet.Read(r)
		if err == io.EOF {
			break
		}
		if err != nil || data {
			return errNotEncrypted
		}
		switch d := p.(type) {
		case *packet.SymmetricKeyEncrypted:
			keys++
		case *packet.SymmetricallyEncrypted:
			if !d.IntegrityProtected {
				return errNotEncrypted
			}
			if _, err := io.Copy(io.Discard, d.Contents); err != nil {
				return errNotEncrypted
			}
			data = true
		case *packet.AEADEncrypted:
			if _, err := io.Copy(io.Discard, d.Contents); err != nil {
				return errNotEncrypted
			}
			data = true
		default:
			return errNotEncrypted
		}
	}
	if keys == 0 || !data {
		return errNotEncrypted
	}
	return nil
}

func cleanText(s string, max int) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s))
	if len([]rune(s)) > max {
		s = string([]rune(s)[:max])
	}
	return s
}

// sender returns the From address: the requested one if the user may send
// as it, else the account address.
func (s *Service) sender(ctx context.Context, u *store.User, from string) (string, error) {
	from = strings.TrimSpace(from)
	if from == "" {
		ids, err := s.st.ListIdentities(ctx, u.ID)
		if err != nil {
			return "", err
		}
		if len(ids) > 0 {
			return ids[0].Email, nil
		}
		return u.Email, nil
	}
	a, err := mail.ParseAddress(from)
	if err != nil {
		return "", httpapi.Invalid(map[string]string{"from": "Not a valid address."})
	}
	ok, err := s.st.CanSendAs(ctx, u.ID, a.Address)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", submit.ErrSenderRefused
	}
	return a.Address, nil
}

func (s *Service) maxAttempts(ctx context.Context) int {
	v, ok, err := s.st.GetSetting(ctx, SettingMaxAttempts)
	if err != nil || !ok {
		return DefaultMaxAttempts
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 1 || n > 20 {
		return DefaultMaxAttempts
	}
	return n
}

func (s *Service) baseURL() string {
	if u, err := url.Parse(s.cfg.PublicURL); err == nil && u.Scheme != "" && u.Host != "" {
		return strings.TrimSuffix(s.cfg.PublicURL, "/")
	}
	return "https://" + strings.TrimSuffix(s.cfg.Hostname, ".")
}

// ---------------------------------------------------------------- sender API

// POST /api/secure/messages — stores the encrypted message and mails each
// recipient their link. 201 {id, expiresAt, links}; a link that could not
// be mailed is removed and reported (sent: false) with a warning.
func (s *Service) create(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	limit := s.cfg.MaxMessageBytes + blobOverhead
	var b CreateBody
	if err := decodeLarge(w, r, &b, limit*4/3+1<<20); err != nil {
		return err
	}
	bad := map[string]string{}
	if len(b.Blob) == 0 {
		bad["blob"] = "The encrypted message is required."
	} else if int64(len(b.Blob)) > limit {
		return &httpapi.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large", Message: "Message too large"}
	}
	if b.ExpiresDays < 1 || b.ExpiresDays > 28 {
		bad["expiresDays"] = "Between 1 and 28 days."
	}
	if len(b.Access.Salt) < 16 || len(b.Access.Salt) > 64 || len(b.Access.Hash) != sha256.Size || !b.Access.KDF.valid() {
		bad["access"] = "Invalid access parameters."
	}
	var rcpts []Recipient
	seen := map[string]bool{}
	for _, rc := range b.Recipients {
		a, err := mail.ParseAddress(strings.TrimSpace(rc.Email))
		if err != nil || a.Name != "" {
			bad["recipients"] = "Not a valid address: " + rc.Email
			continue
		}
		k := strings.ToLower(a.Address)
		if !seen[k] {
			seen[k] = true
			rcpts = append(rcpts, Recipient{Email: a.Address, Name: cleanText(rc.Name, 100)})
		}
	}
	if len(rcpts) == 0 && bad["recipients"] == "" {
		bad["recipients"] = "At least one recipient is required."
	}
	if len(rcpts) > maxRecipients {
		bad["recipients"] = "At most " + strconv.Itoa(maxRecipients) + " recipients."
	}
	if len(bad) > 0 {
		return httpapi.Invalid(bad)
	}
	if err := checkPasswordMessage(bytes.NewReader(b.Blob)); err != nil {
		return err
	}
	if err := aliases.CheckReplyFrom(ctx, s.st, u, b.From, b.ReplyToID, b.ForwardOfID); err != nil {
		return err
	}
	from, err := s.sender(ctx, u, b.From)
	if err != nil {
		return err
	}
	fromName := cleanText(b.FromName, 100)
	if fromName == "" && strings.EqualFold(from, u.Email) {
		fromName = u.DisplayName
	}
	// Recorded now: the alias may be deleted while the links still work.
	fromAlias, err := aliases.IsAlias(ctx, s.st, from)
	if err != nil {
		return err
	}
	var active int
	if err := s.st.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM securemsg_messages WHERE user_id = ? AND expires_at > ?`,
		u.ID, s.now().UnixMilli()).Scan(&active); err != nil {
		return err
	}
	if active >= maxActivePerUser {
		return httpapi.Conflict("too_many", "You have too many active password-protected messages. Revoke some first.")
	}

	now := s.now()
	id, file := newHexID(), newHexID()
	expires := now.Add(time.Duration(b.ExpiresDays) * 24 * time.Hour)
	kdf, _ := json.Marshal(b.Access.KDF)
	if err := s.writeFile(file, b.Blob); err != nil {
		return err
	}
	links := make([]string, len(rcpts))
	for i := range rcpts {
		links[i] = newLinkID()
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO securemsg_messages
			(id, user_id, sender, sender_name, hint, access_salt, access_kdf, access_hash, file, size, created_at, expires_at, from_alias)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, u.ID, from, fromName, cleanText(b.Hint, maxHint), b.Access.Salt, string(kdf), b.Access.Hash, file,
			len(b.Blob), now.UnixMilli(), expires.UnixMilli(), fromAlias); err != nil {
			return err
		}
		for i, rc := range rcpts {
			if _, err := tx.ExecContext(ctx, `INSERT INTO securemsg_links (id, message_id, recipient) VALUES (?, ?, ?)`,
				links[i], id, rc.Email); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		s.removeFile(file)
		return err
	}

	res := StatusDTO{ID: id, CreatedAt: now.UTC(), ExpiresAt: expires.UTC(), Hint: cleanText(b.Hint, maxHint)}
	lang := s.notifyLang(ctx, u.ID, r)
	var firstErr error
	sent := 0
	for i, rc := range rcpts {
		err := s.notify(ctx, u.ID, from, fromName, lang, rc, links[i], expires)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			_ = s.st.Write(ctx, func(tx *store.Tx) error {
				_, err := tx.ExecContext(ctx, `DELETE FROM securemsg_links WHERE id = ?`, links[i])
				return err
			})
		} else {
			sent++
		}
		res.Links = append(res.Links, LinkDTO{Recipient: rc.Email, Sent: err == nil})
	}
	if sent == 0 {
		s.delete(context.WithoutCancel(ctx), id)
		return firstErr
	}
	if firstErr != nil {
		res.Warning = "Not every recipient could be sent the link."
	}
	httpapi.JSON(w, http.StatusCreated, res)
	return nil
}

// bodyName is the sender's display name as the notification text shows it
// (quoted, next to the address): without control and format characters,
// without anything that reads as a link, and short. The name is the
// sender's own text and must not pass for part of our message.
func bodyName(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		if r == '"' || r == '<' || r == '>' {
			return '\''
		}
		return r
	}, name)
	var kept []string
	for _, f := range strings.Fields(name) {
		l := strings.ToLower(f)
		if strings.Contains(l, "://") || strings.HasPrefix(l, "www.") || strings.Contains(l, "@") || linkLike.MatchString(l) {
			continue
		}
		kept = append(kept, f)
	}
	out := []rune(strings.Join(kept, " "))
	if len(out) > 64 {
		out = out[:64]
	}
	return strings.TrimSpace(string(out))
}

// linkLike: a word that a mail client would turn into a link (host.tld or host.tld/path).
var linkLike = regexp.MustCompile(`[a-z0-9-]+\.[a-z]{2,}(?:[/:?#]|$)`)

// The notification's language: the sender's web.language preference, else
// the language the sender's browser asked for (Accept-Language), else both
// (the recipients are external and their language is unknown).
const (
	langDE   = "de"
	langEN   = "en"
	langBoth = ""
)

// notifyLang picks the notification language for user userID sending r.
func (s *Service) notifyLang(ctx context.Context, userID int64, r *http.Request) string {
	if m, err := s.st.UserSettings(ctx, userID); err == nil {
		if l := m["web.language"]; l == langDE || l == langEN {
			return l
		}
	}
	return acceptLang(r.Header.Get("Accept-Language"))
}

// acceptLang picks de or en from an Accept-Language header by preference
// ("" when it names neither), as internal/accounts does for its mails.
func acceptLang(h string) string {
	best, bestQ := "", 0.0
	for _, part := range strings.Split(h, ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		q := 1.0
		if v, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				q = f
			}
		}
		primary, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(name)), "-")
		if (primary == langDE || primary == langEN) && q > bestQ {
			best, bestQ = primary, q
		}
	}
	return best
}

// notifyText is the notification body in one language; who is the quoted
// sender and url the link.
func notifyText(lang, who, url string, expires time.Time) string {
	if lang == langEN {
		return fmt.Sprintf("%s sent you an encrypted message:\r\n%s\r\n(available until %s)\r\n\r\n"+
			"The sender gives you the password another way.\r\n", who, url, expires.UTC().Format("2006-01-02"))
	}
	return fmt.Sprintf("%s hat dir eine verschlüsselte Nachricht geschickt:\r\n%s\r\n(abrufbar bis %s)\r\n\r\n"+
		"Das Passwort bekommst du vom Absender auf einem anderen Weg.\r\n", who, url, expires.UTC().Format("02.01.2006"))
}

// notifySubject is the notification's subject in lang (both languages for langBoth).
func notifySubject(lang, name string) string {
	switch lang {
	case langDE:
		return "Verschlüsselte Nachricht von " + name
	case langEN:
		return "Encrypted message from " + name
	}
	return "Verschlüsselte Nachricht von " + name + " / Encrypted message from " + name
}

// notify mails rc the link: a short plain message in lang (German, English,
// or both for langBoth). It goes through the user's normal sending (limits,
// DKIM).
func (s *Service) notify(ctx context.Context, userID int64, from, fromName, lang string, rc Recipient, link string, expires time.Time) error {
	name := bodyName(fromName)
	who := from
	if name != "" {
		who = `"` + name + `" <` + from + ">"
	}
	u := s.baseURL() + "/s/" + link
	var body bytes.Buffer
	qp := quotedprintable.NewWriter(&body)
	if lang == langBoth {
		fmt.Fprint(qp, notifyText(langDE, who, u, expires))
		fmt.Fprint(qp, "\r\n----------------------------------------\r\n\r\n")
		fmt.Fprint(qp, notifyText(langEN, who, u, expires))
	} else {
		fmt.Fprint(qp, notifyText(lang, who, u, expires))
	}
	_ = qp.Close()

	fromHdr := (&mail.Address{Name: fromName, Address: from}).String()
	toHdr := (&mail.Address{Name: rc.Name, Address: rc.Email}).String()
	if name == "" {
		name = from
	}
	subject := mime.QEncoding.Encode("utf-8", notifySubject(lang, name))
	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\n", fromHdr, toHdr, subject)
	msg.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	msg.Write(body.Bytes())
	prep, err := s.st.PrepareMessage(ctx, &msg)
	if err != nil {
		return err
	}
	defer prep.Close()
	_, err = s.out.Submit(ctx, submit.Submission{Kind: submit.KindUser, UserID: userID, MailFrom: from,
		Rcpts: []string{rc.Email}, Message: prep, Source: "web-secure"})
	return err
}

type messageRow struct {
	id, sender, senderName, hint, file string
	userID                             int64
	fromAlias                          bool // sent from a hide-my-email alias (0002_from_alias)
	salt, hash                         []byte
	kdf                                KDF
	created, expires                   time.Time
}

func (s *Service) ownMessage(ctx context.Context, r *http.Request) (*messageRow, error) {
	id := r.PathValue("id")
	if !validHexID(id) {
		return nil, httpapi.ErrNotFound
	}
	m, err := s.messageByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if m.userID != httpapi.UserFrom(ctx).ID {
		return nil, httpapi.ErrNotFound
	}
	return m, nil
}

func (s *Service) messageByID(ctx context.Context, id string) (*messageRow, error) {
	var m messageRow
	var kdf string
	var created, expires int64
	err := s.st.Reader().QueryRowContext(ctx, `SELECT id, user_id, sender, sender_name, hint, file, access_salt, access_hash, access_kdf, created_at, expires_at, from_alias
		FROM securemsg_messages WHERE id = ?`, id).Scan(&m.id, &m.userID, &m.sender, &m.senderName, &m.hint, &m.file,
		&m.salt, &m.hash, &kdf, &created, &expires, &m.fromAlias)
	if err != nil {
		return nil, notFound(err)
	}
	_ = json.Unmarshal([]byte(kdf), &m.kdf)
	m.created, m.expires = time.UnixMilli(created).UTC(), time.UnixMilli(expires).UTC()
	if !s.now().Before(m.expires) {
		return nil, httpapi.ErrNotFound
	}
	return &m, nil
}

// fromAlias reports whether m was sent from a hide-my-email alias: the flag
// recorded when it was created, else (a message from before the flag, or an
// alias since deleted) the register of every alias ever issued, so the /s/
// page never hands out the account key for one.
func (s *Service) fromAlias(ctx context.Context, m *messageRow) (bool, error) {
	if m.fromAlias {
		return true, nil
	}
	return aliases.Issued(ctx, s.st, m.sender)
}

func notFound(err error) error {
	if errors.Is(err, errNoRows) {
		return httpapi.ErrNotFound
	}
	return err
}

// GET /api/secure/messages/{id}
func (s *Service) status(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := s.ownMessage(ctx, r)
	if err != nil {
		return err
	}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT recipient, burned, opened_at, replied_at FROM securemsg_links WHERE message_id = ? ORDER BY recipient`, m.id)
	if err != nil {
		return err
	}
	defer rows.Close()
	res := StatusDTO{ID: m.id, CreatedAt: m.created, ExpiresAt: m.expires, Hint: m.hint, Links: []LinkDTO{}}
	for rows.Next() {
		var l LinkDTO
		var opened, replied *int64
		if err := rows.Scan(&l.Recipient, &l.Burned, &opened, &replied); err != nil {
			return err
		}
		l.Sent = true
		l.Opened, l.Replied = msPtr(opened), msPtr(replied)
		res.Links = append(res.Links, l)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, res)
	return nil
}

func msPtr(v *int64) *time.Time {
	if v == nil {
		return nil
	}
	t := time.UnixMilli(*v).UTC()
	return &t
}

// DELETE /api/secure/messages/{id}
func (s *Service) revoke(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := s.ownMessage(ctx, r)
	if err != nil {
		return err
	}
	s.delete(ctx, m.id)
	httpapi.NoContent(w)
	return nil
}

// delete removes a message, its links and its file.
func (s *Service) delete(ctx context.Context, id string) {
	var file string
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT file FROM securemsg_messages WHERE id = ?`, id).Scan(&file); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM securemsg_messages WHERE id = ?`, id)
		return err
	})
	if err != nil && !errors.Is(err, errNoRows) {
		s.log.Warn("securemsg: delete", "err", err)
		return
	}
	s.removeFile(file)
}

// Sweep deletes expired messages and files no row refers to.
func (s *Service) Sweep(ctx context.Context) error {
	now := s.now()
	var files []string
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		rows, err := tx.QueryContext(ctx, `DELETE FROM securemsg_messages WHERE expires_at <= ? RETURNING file`, now.UnixMilli())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f string
			if err := rows.Scan(&f); err != nil {
				return err
			}
			files = append(files, f)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, f := range files {
		s.removeFile(f)
	}
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	known := map[string]bool{}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT file FROM securemsg_messages`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var f string
		if err := rows.Scan(&f); err != nil {
			rows.Close()
			return err
		}
		known[f+".pgp"] = true
	}
	rows.Close()
	for _, e := range entries {
		if e.IsDir() || known[e.Name()] {
			continue
		}
		info, err := e.Info()
		if err != nil || now.Sub(info.ModTime()) < orphanGrace {
			continue // a create in progress writes the file before its row
		}
		_ = os.Remove(filepath.Join(s.dir, e.Name()))
	}
	return nil
}

// ---------------------------------------------------------------- public page

type linkRow struct {
	id, recipient string
	failed        int
	burned        bool
	opened        *int64
	replied       *int64
	msg           *messageRow
}

// link loads a usable link (not burned, message not expired); every other
// case is the same 404.
func (s *Service) link(ctx context.Context, r *http.Request) (*linkRow, error) {
	id := r.PathValue("link")
	if !validLinkID(id) {
		return nil, httpapi.ErrNotFound
	}
	var l linkRow
	var msgID string
	err := s.st.Reader().QueryRowContext(ctx, `SELECT id, message_id, recipient, failed, burned, opened_at, replied_at
		FROM securemsg_links WHERE id = ?`, id).Scan(&l.id, &msgID, &l.recipient, &l.failed, &l.burned, &l.opened, &l.replied)
	if err != nil {
		return nil, notFound(err)
	}
	if l.burned {
		return nil, httpapi.ErrNotFound
	}
	if l.msg, err = s.messageByID(ctx, msgID); err != nil {
		return nil, err
	}
	return &l, nil
}

var errSlowDown = &httpapi.Error{Status: http.StatusTooManyRequests, Code: "rate_limited",
	Message: "Too many attempts, wait a minute", RetryAfter: time.Minute}

// PublicInfo is what the page shows before the password.
type PublicInfo struct {
	Sender       string    `json:"sender"`
	SenderName   string    `json:"senderName"`
	Recipient    string    `json:"recipient"`
	Hint         string    `json:"hint"`
	ExpiresAt    time.Time `json:"expiresAt"`
	Salt         []byte    `json:"salt"`
	KDF          KDF       `json:"kdf"`
	AttemptsLeft int       `json:"attemptsLeft"`
	CanReply     bool      `json:"canReply"`
	ReplyKey     string    `json:"replyKey,omitempty"` // armored: the sender's active public key
}

// GET /api/secure/s/{link}
func (s *Service) publicInfo(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	if !validLinkID(r.PathValue("link")) { // before the limiter: no bucket for junk ids
		return httpapi.ErrNotFound
	}
	if s.infos.allow(r.PathValue("link"), s.now()) > 0 {
		return errSlowDown
	}
	l, err := s.link(ctx, r)
	if err != nil {
		return err
	}
	info := PublicInfo{Sender: l.msg.sender, SenderName: l.msg.senderName, Recipient: l.recipient, Hint: l.msg.hint,
		ExpiresAt: l.msg.expires, Salt: l.msg.salt, KDF: l.msg.kdf, AttemptsLeft: max(0, s.maxAttempts(ctx)-l.failed)}
	if l.replied == nil {
		// From a hide-my-email alias there is no reply: the account key
		// names the account's address and its fingerprint would tie the
		// alias to it (and to the user's other aliases).
		hidden, err := s.fromAlias(ctx, l.msg)
		if err != nil {
			return err
		}
		if pk, err := s.st.ActivePublicKey(ctx, l.msg.userID); err == nil && !hidden {
			info.CanReply, info.ReplyKey = true, pk.Armored()
		}
	}
	noStore(w)
	httpapi.JSON(w, http.StatusOK, info)
	return nil
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

type accessBody struct {
	Access []byte `json:"access"` // base64: the access key (32 bytes)
}

// checkAccess compares the access key. Every attempt, right or wrong, first
// passes the RAM limit and then reserves one of the link's attempts in the
// database (atomically, so parallel guesses cannot overshoot the limit);
// only then is the key compared. A right key gives its attempt back; a
// wrong one keeps it and burns the link at the limit. A limited or refused
// attempt is never compared, so its answer tells nothing about the key.
// Answers 403 wrong_password with attemptsLeft in the message's fields, 410
// when this attempt burned the link, or 404 once burned.
func (s *Service) checkAccess(ctx context.Context, l *linkRow, access []byte) error {
	if s.tries.allow(l.id, s.now()) > 0 {
		return errSlowDown
	}
	maxN := s.maxAttempts(ctx)
	var failed int
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		return tx.QueryRowContext(ctx, `UPDATE securemsg_links SET failed = failed + 1
			WHERE id = ? AND burned = 0 AND failed < ? RETURNING failed`, l.id, maxN).Scan(&failed)
	})
	if err != nil {
		return notFound(err) // burned, or every attempt is taken
	}
	sum := sha256.Sum256(access)
	if len(access) == 32 && subtle.ConstantTimeCompare(sum[:], l.msg.hash) == 1 {
		// Give the reserved attempt back (never more: earlier wrong ones stay).
		_ = s.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE securemsg_links SET failed = failed - 1 WHERE id = ? AND failed > 0`, l.id)
			return err
		})
		return nil
	}
	burned := failed >= maxN
	if burned {
		if err := s.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE securemsg_links SET burned = 1 WHERE id = ?`, l.id)
			return err
		}); err != nil {
			return err
		}
	}
	if burned {
		s.dropIfAllBurned(ctx, l.msg.id)
		return &httpapi.Error{Status: http.StatusGone, Code: "burned", Message: "Too many wrong passwords. The message has been deleted."}
	}
	left := maxN - failed
	return &httpapi.Error{Status: http.StatusForbidden, Code: "wrong_password", Message: "Wrong password",
		Fields: map[string]string{"attemptsLeft": strconv.Itoa(left)}}
}

// dropIfAllBurned deletes the message once no link can open it anymore.
func (s *Service) dropIfAllBurned(ctx context.Context, msgID string) {
	var open int
	if err := s.st.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM securemsg_links WHERE message_id = ? AND burned = 0`, msgID).Scan(&open); err != nil {
		return
	}
	if open == 0 {
		s.delete(ctx, msgID)
	}
}

// POST /api/secure/s/{link}/open {access} → {blob}
func (s *Service) open(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var b accessBody
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	l, err := s.link(ctx, r)
	if err != nil {
		return err
	}
	if err := s.checkAccess(ctx, l, b.Access); err != nil {
		return err
	}
	data, err := os.ReadFile(s.path(l.msg.file))
	if errors.Is(err, os.ErrNotExist) {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	if l.opened == nil {
		_ = s.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE securemsg_links SET opened_at = ? WHERE id = ? AND opened_at IS NULL`, s.now().UnixMilli(), l.id)
			return err
		})
	}
	noStore(w)
	httpapi.JSON(w, http.StatusOK, map[string]any{"blob": data})
	return nil
}

// ReplyBody is the body of POST /api/secure/s/{link}/reply: the reply as
// the browser encrypted it to the sender's key (the full RFC 5322 message,
// and its {"subject","preview"} meta).
type ReplyBody struct {
	Access    []byte `json:"access"`
	Blob      []byte `json:"blob"`
	EncMeta   []byte `json:"encMeta"`
	Size      int64  `json:"size"`
	InReplyTo string `json:"inReplyTo"`
}

// errAliasNoReply: a message from a hide-my-email alias takes no reply (the
// page gets no key to encrypt one to; see publicInfo).
var errAliasNoReply = httpapi.Conflict("no_key", "The sender cannot receive encrypted replies")

// errBusy: as many public replies as maxReplyUploads are being read already.
var errBusy = &httpapi.Error{Status: http.StatusServiceUnavailable, Code: "busy",
	Message: "Too many replies are being sent right now, try again shortly", RetryAfter: 10 * time.Second}

// POST /api/secure/s/{link}/reply — files the one reply in the sender's
// inbox, sealed (the server checks it is encrypted to the sender's keys).
func (s *Service) reply(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	limit := s.cfg.MaxMessageBytes + blobOverhead
	// Everything cheap comes before the body: anyone may call this route,
	// and the body can be tens of MB, so junk ids, a busy link and unknown
	// links never get as far as reading it.
	if !validLinkID(r.PathValue("link")) { // before the limiter: no bucket for junk ids
		return httpapi.ErrNotFound
	}
	if s.replies.allow(r.PathValue("link"), s.now()) > 0 {
		return errSlowDown
	}
	l, err := s.link(ctx, r)
	if err != nil {
		return err
	}
	select {
	case s.uploads <- struct{}{}:
		defer func() { <-s.uploads }()
	default:
		return errBusy
	}
	var b ReplyBody
	if err := decodeLarge(w, r, &b, limit*4/3+1<<20); err != nil {
		return err
	}
	if err := s.checkAccess(ctx, l, b.Access); err != nil {
		return err
	}
	if l.replied != nil {
		return httpapi.Conflict("already_replied", "You have already replied to this message.")
	}
	if hidden, err := s.fromAlias(ctx, l.msg); err != nil {
		return err
	} else if hidden {
		return errAliasNoReply
	}
	if len(b.Blob) == 0 || len(b.EncMeta) == 0 || len(b.EncMeta) > maxEncMeta || b.Size <= 0 || b.Size > s.cfg.MaxMessageBytes {
		return httpapi.BadRequest("invalid", "blob, encMeta and size are required")
	}
	if int64(len(b.Blob)) > limit {
		return &httpapi.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large", Message: "Message too large"}
	}
	now := s.now().UTC()
	meta := &mailmsg.Meta{
		MessageID: newHexID() + "@" + strings.TrimSuffix(s.cfg.Hostname, "."),
		From:      []mailmsg.Address{{Email: strings.ToLower(l.recipient)}},
		To:        []mailmsg.Address{{Name: l.msg.senderName, Email: l.msg.sender}},
		Date:      now,
	}
	if id := cleanMsgID(b.InReplyTo); id != "" {
		meta.InReplyTo, meta.References = id, []string{id}
	}
	// The size counts against the sender's quota: never less than what is
	// stored, whatever the client claims for the plaintext.
	prep, err := s.st.PrepareClientSealed(ctx, l.msg.userID, bytes.NewReader(b.Blob), limit, store.ClientSealed{
		Meta: meta, Size: max(b.Size, int64(len(b.Blob))), EncMeta: b.EncMeta,
	})
	b.Blob = nil
	if errors.Is(err, store.ErrNotOpenPGP) {
		return httpapi.BadRequest("not_openpgp", "The reply must be encrypted to the sender's key")
	}
	if errors.Is(err, store.ErrNoKey) {
		return httpapi.Conflict("no_key", "The sender cannot receive encrypted replies")
	}
	if err != nil {
		return err
	}
	defer prep.Close()
	inbox, err := s.st.MailboxBySpecialUse(ctx, l.msg.userID, store.SpecialInbox)
	if err != nil {
		return err
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE securemsg_links SET replied_at = ? WHERE id = ? AND replied_at IS NULL`, now.UnixMilli(), l.id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errAlreadyReplied
		}
		// Filed like delivered mail: to the address the message came from,
		// which the user's answer then goes out from.
		_, err = tx.AppendMessage(ctx, store.AppendParams{MailboxID: inbox.ID, Message: prep, DeliveredTo: l.msg.sender,
			Keywords: []string{ReplyKeyword}})
		return err
	})
	if errors.Is(err, errAlreadyReplied) {
		return httpapi.Conflict("already_replied", "You have already replied to this message.")
	}
	if errors.Is(err, store.ErrQuotaExceeded) {
		return &httpapi.Error{Status: http.StatusInsufficientStorage, Code: "mailbox_full", Message: "The sender's mailbox is full."}
	}
	if err != nil {
		return err
	}
	noStore(w)
	httpapi.JSON(w, http.StatusCreated, map[string]any{"ok": true})
	return nil
}

var errAlreadyReplied = errors.New("securemsg: already replied")

// ReplyKeyword marks a reply filed through a password link. Its plaintext
// (headers included) is whatever the replier encrypted, so the web reader
// shows the sender and date the server recorded (meta: the link's
// recipient) and names a different From inside as not verified
// (web/src/features/mail/clientmsg.ts). Only this server sets it.
const ReplyKeyword = "$UplanceSecureReply"

// cleanMsgID returns a Message-ID without brackets, or "".
func cleanMsgID(s string) string {
	s = strings.TrimSpace(strings.Trim(strings.TrimSpace(s), "<>"))
	if s == "" || len(s) > 250 || !strings.Contains(s, "@") || strings.ContainsAny(s, " <>\r\n\t\"") {
		return ""
	}
	return s
}
