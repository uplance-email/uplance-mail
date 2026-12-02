package webmail

// End-to-end encrypted sending (docs/E2EE.md, stage C): the browser builds
// the whole message, signs it and encrypts it as PGP/MIME (RFC 3156) to
// every recipient and the sender. The server cannot read it; it checks
// the sender and the structure, adds Date and Message-ID when missing, and
// queues it like any other user mail (limits, DKIM, Autocrypt). The Sent
// copy is the same message, sealed to the user, or sentCopy when given: a
// message from a hide-my-email alias is not signed and is encrypted to the
// recipients only, and its Sent copy is encrypted to the user separately.
//
//	POST /api/mail/send-encrypted  {envelope: {from, to, cc, bcc}, message: base64, saveSent?, draftId?, replyToId?, forwardOfId?, sendAt?, sentCopy?}
//
// With sendAt the message waits in the outbox until then (outbox.go,
// scheduled send) and is checked again before it goes; answered 202.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"uplancemail/internal/aliases"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// maxEncryptedRcpts bounds the envelope of one encrypted message.
const maxEncryptedRcpts = 100

// EncryptedEnvelope is who the message goes to: the server cannot read the
// headers' meaning beyond what it parses, so the browser names the SMTP
// envelope. Bcc recipients are only in the envelope.
type EncryptedEnvelope struct {
	From string   `json:"from"`
	To   []string `json:"to"`
	Cc   []string `json:"cc"`
	Bcc  []string `json:"bcc"`
}

// EncryptedBody is the body of POST /api/mail/send-encrypted.
type EncryptedBody struct {
	Envelope EncryptedEnvelope `json:"envelope"`
	Message  []byte            `json:"message"` // base64: the RFC 5322 PGP/MIME message
	// SaveSent: file the message in Sent (default). The browser sends one
	// copy per Bcc recipient with it off.
	SaveSent    *bool `json:"saveSent,omitempty"`
	DraftID     int64 `json:"draftId,omitempty"`
	ReplyToID   int64 `json:"replyToId,omitempty"`
	ForwardOfID int64 `json:"forwardOfId,omitempty"`
	// SendAt: schedule it (30 s to a year ahead).
	SendAt *time.Time `json:"sendAt,omitempty"`
	// SentCopy (base64, optional): the copy to file in Sent instead of
	// Message, an RFC 3156 message from the same sender encrypted to the
	// user only. A message from a hide-my-email alias is encrypted to the
	// recipients only (no key id of the account in it), so the user could
	// not read that one. Ignored with saveSent false.
	SentCopy []byte `json:"sentCopy,omitempty"`
}

var errNotPGPMIME = httpapi.BadRequest("not_pgp_mime", "The message must be an OpenPGP/MIME encrypted message (RFC 3156)")

// POST /api/mail/send-encrypted
func (h *handlers) sendEncrypted(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	user := httpapi.UserFrom(ctx)
	release, err := h.compose.acquire(user.ID)
	if err != nil {
		return err
	}
	defer release()
	max := h.cfg.MaxMessageBytes
	var b EncryptedBody
	if err := decodeLarge(w, r, &b, max*4/3+1<<20); err != nil {
		return err
	}
	if int64(len(b.Message)) > max-1024 {
		return tooLarge(max)
	}
	if len(b.Message) == 0 {
		return httpapi.BadRequest("invalid", "message is required")
	}
	if b.SendAt != nil {
		if err := checkSendAt(*b.SendAt, time.Now()); err != nil {
			return err
		}
	}
	if b.SaveSent != nil && !*b.SaveSent {
		b.DraftID = 0 // a Bcc copy: the draft goes with the main message
	}
	unclaim, err := h.claimDraft(ctx, user.ID, b.DraftID)
	if err != nil {
		return err
	}
	defer unclaim()
	from, _, err := h.sender(ctx, user, b.Envelope.From)
	if err != nil {
		return err
	}
	if strings.TrimSpace(b.Envelope.From) == "" {
		return httpapi.Invalid(map[string]string{"from": "The sender is required."})
	}
	if err := aliases.CheckReplyFrom(ctx, h.st, user, b.Envelope.From, b.ReplyToID, b.ForwardOfID); err != nil {
		return err
	}
	rcpts, err := encryptedRcpts(b.Envelope)
	if err != nil {
		return err
	}
	hdr, err := checkPGPMIME(b.Message)
	if err != nil {
		return err
	}
	// The From header must be the envelope's sender (the queue checks that
	// the user may send as it once more).
	if err := checkEncryptedSender(hdr, from.Address); err != nil {
		return err
	}
	saveSent := b.SaveSent == nil || *b.SaveSent
	if !saveSent {
		b.SentCopy = nil
	}
	if int64(len(b.SentCopy)) > max-1024 {
		return tooLarge(max)
	}
	if err := h.checkAliasEncrypted(ctx, user.ID, from.Address, b.Message, saveSent && len(b.SentCopy) == 0); err != nil {
		return err
	}
	if len(b.SentCopy) > 0 {
		// The same rules for the user's own copy: nothing readable on the
		// server, the same sender.
		shdr, err := checkPGPMIME(b.SentCopy)
		if err != nil {
			return err
		}
		if err := checkEncryptedSender(shdr, from.Address); err != nil {
			return err
		}
	}
	var add strings.Builder
	if hdr.Get("Date") == "" && b.SendAt == nil { // a scheduled one is dated when it goes
		add.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	}
	if hdr.Get("Message-Id") == "" {
		add.WriteString("Message-ID: <" + newMessageID(domainOf(from.Address)) + ">\r\n")
	}
	prep, err := h.st.PrepareMessage(ctx, io.MultiReader(strings.NewReader(add.String()), bytes.NewReader(b.Message)))
	b.Message = nil
	if errors.Is(err, store.ErrTooLarge) {
		return tooLarge(max)
	}
	if err != nil {
		return err
	}
	defer prep.Close()
	// sentPrep is what goes into Sent: the outgoing message itself, or the
	// copy encrypted to the user (from an alias). Both carry the same Date
	// and Message-ID the server added.
	sentPrep := prep
	if len(b.SentCopy) > 0 {
		sentPrep, err = h.st.PrepareMessage(ctx, io.MultiReader(strings.NewReader(add.String()), bytes.NewReader(b.SentCopy)))
		b.SentCopy = nil
		if errors.Is(err, store.ErrTooLarge) {
			return tooLarge(max)
		}
		if err != nil {
			return err
		}
		defer sentPrep.Close()
	}
	if saveSent {
		if err := h.checkSentQuota(ctx, user.ID, sentPrep.Size); err != nil {
			return err
		}
	}
	if b.SendAt != nil {
		f := &followUp{DraftID: b.DraftID, ReplyToID: b.ReplyToID, ForwardOfID: b.ForwardOfID}
		if !saveSent {
			f.DraftID = 0
		}
		for _, a := range append(append(append([]string(nil), b.Envelope.To...), b.Envelope.Cc...), b.Envelope.Bcc...) {
			f.Contacts = append(f.Contacts, mailmsg.Address{Email: strings.TrimSpace(a)})
		}
		p := parked{kind: kindScheduled, sendAt: *b.SendAt, from: from.Address, rcpts: rcpts,
			f: f, encrypted: true, saveSent: saveSent}
		if sentPrep != prep {
			p.sentCopy = sentPrep
		}
		id, err := h.park(ctx, user, prep, p)
		if err != nil {
			return err
		}
		writeParked(w, id, kindScheduled, *b.SendAt)
		return nil
	}
	receipt, err := h.out.Submit(ctx, submit.Submission{
		Kind: submit.KindUser, UserID: user.ID, MailFrom: from.Address, Rcpts: rcpts,
		Message: prep, Source: "web-e2ee",
	})
	if err != nil {
		return err
	}
	res := SendResultDTO{QueueID: receipt.ID}
	if saveSent {
		f := &followUp{DraftID: b.DraftID, ReplyToID: b.ReplyToID, ForwardOfID: b.ForwardOfID}
		for _, a := range append(append(append([]string(nil), b.Envelope.To...), b.Envelope.Cc...), b.Envelope.Bcc...) {
			f.Contacts = append(f.Contacts, mailmsg.Address{Email: strings.TrimSpace(a)})
		}
		h.finishSend(ctx, user.ID, f, sentPrep, &res, nil)
	} else if err := h.st.Write(ctx, func(tx *store.Tx) error {
		var cs []mailmsg.Address
		for _, a := range b.Envelope.Bcc {
			cs = append(cs, mailmsg.Address{Email: strings.TrimSpace(a)})
		}
		return rememberContacts(ctx, tx, user.ID, cs)
	}); err != nil {
		h.log.Warn("webmail: remember contacts", "user", user.ID, "err", err)
	}
	httpapi.JSON(w, http.StatusOK, res)
	return nil
}

var (
	errAliasOwnKey = httpapi.BadRequest("alias_own_key",
		"A message from a hide-my-email alias must not be encrypted to your own key: it would tie the alias to your account")
	errAliasSentCopy = httpapi.BadRequest("sent_copy_required",
		"A message from a hide-my-email alias needs its Sent copy (sentCopy), encrypted to you separately")
)

// isHidden reports whether email is one of the aliases in hidden
// (aliases.Emails), with or without a "+tag": "alias+x@" is delivered to the
// alias and names it just the same.
func isHidden(hidden map[string]bool, email string) bool {
	base, err := store.BaseAddress(email)
	return err == nil && hidden[base]
}

// checkAliasEncrypted refuses an end-to-end message from a hide-my-email
// alias whose session keys name one of the user's own keys: the same key id
// in mail from two aliases would link them (and the key's WKD entry names
// the account). The browser encrypts such mail to the recipients only and
// sends the Sent copy apart (needCopy: it did not).
func (h *handlers) checkAliasEncrypted(ctx context.Context, userID int64, from string, raw []byte, needCopy bool) error {
	hidden, err := aliases.Emails(ctx, h.st, userID)
	if err != nil {
		return err
	}
	if !isHidden(hidden, from) {
		return nil
	}
	if needCopy {
		return errAliasSentCopy
	}
	keys, err := h.st.UserKeys(ctx, userID)
	if err != nil {
		return err
	}
	own := map[uint64]bool{}
	for _, k := range keys {
		el, err := openpgp.ReadKeyRing(bytes.NewReader(k.Public))
		if err != nil {
			continue
		}
		for _, e := range el {
			own[e.PrimaryKey.KeyId] = true
			for _, sk := range e.Subkeys {
				own[sk.PublicKey.KeyId] = true
			}
		}
	}
	ids, err := sessionKeyIDs(raw)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if own[id] {
			return errAliasOwnKey
		}
	}
	return nil
}

// sessionKeyIDs lists the key ids of the public-key session key packets of
// a message checkPGPMIME accepted (0 = a wildcard recipient).
func sessionKeyIDs(raw []byte) ([]uint64, error) {
	tp := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw)))
	hdr, err := tp.ReadMIMEHeader()
	if err != nil {
		return nil, errNotPGPMIME
	}
	_, params, err := mime.ParseMediaType(hdr.Get("Content-Type"))
	if err != nil {
		return nil, errNotPGPMIME
	}
	mr := multipart.NewReader(tp.R, params["boundary"])
	for {
		p, err := mr.NextRawPart()
		if err != nil {
			return nil, errNotPGPMIME
		}
		if ct, _, _ := mime.ParseMediaType(p.Header.Get("Content-Type")); ct != "application/octet-stream" {
			continue
		}
		block, err := armor.Decode(p)
		if err != nil {
			return nil, errNotPGPMIME
		}
		var ids []uint64
		pr := packet.NewReader(block.Body)
		for {
			pk, err := pr.Next()
			if err != nil {
				return ids, nil // the session keys come first; checkPGPMIME read the rest
			}
			switch k := pk.(type) {
			case *packet.EncryptedKey:
				ids = append(ids, k.KeyId)
			case *packet.SymmetricKeyEncrypted:
			default:
				return ids, nil
			}
		}
	}
}

// checkEncryptedSender: the From (and a Sender) header of an encrypted
// message must be the envelope's sender.
func checkEncryptedSender(hdr textproto.MIMEHeader, sender string) error {
	hf, err := mail.ParseAddress(hdr.Get("From"))
	if err != nil || !strings.EqualFold(hf.Address, sender) {
		return httpapi.Invalid(map[string]string{"from": "The From header must be the sender."})
	}
	if v := hdr.Get("Sender"); v != "" {
		if sa, err := mail.ParseAddress(v); err != nil || !strings.EqualFold(sa.Address, sender) {
			return httpapi.Invalid(map[string]string{"from": "The Sender header must be the sender."})
		}
	}
	return nil
}

func domainOf(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		return addr[i+1:]
	}
	return "localhost"
}

// encryptedRcpts validates and merges the envelope's recipients.
func encryptedRcpts(e EncryptedEnvelope) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	bad := map[string]string{}
	for field, list := range map[string][]string{"to": e.To, "cc": e.Cc, "bcc": e.Bcc} {
		for _, s := range list {
			a, err := mail.ParseAddress(strings.TrimSpace(s))
			if err != nil || a.Name != "" || !strings.Contains(a.Address, "@") {
				bad[field] = "Not a valid address: " + s
				continue
			}
			k := strings.ToLower(a.Address)
			if !seen[k] {
				seen[k] = true
				out = append(out, a.Address)
			}
		}
	}
	if len(bad) > 0 {
		return nil, httpapi.Invalid(bad)
	}
	if len(out) == 0 {
		return nil, submit.ErrNoRecipients
	}
	if len(out) > maxEncryptedRcpts {
		return nil, httpapi.Invalid(map[string]string{"to": "Too many recipients."})
	}
	return out, nil
}

// checkPGPMIME accepts exactly an RFC 3156 encrypted message: a
// multipart/encrypted body with protocol application/pgp-encrypted, the
// version part ("Version: 1"), and one application/octet-stream part
// holding an armored OpenPGP message made only of encrypted session keys
// and one integrity-protected encrypted data packet. Nothing readable
// besides the headers; a Bcc header is refused (it would reach every
// recipient), and so is a second From or Sender (only the first would be
// checked against the sender). The structure headers appear once, and
// nothing but white space follows the closing boundary. Answers the
// top-level header.
func checkPGPMIME(raw []byte) (textproto.MIMEHeader, error) {
	tp := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw)))
	hdr, err := tp.ReadMIMEHeader()
	if err != nil {
		return nil, errNotPGPMIME
	}
	if len(hdr.Values("Bcc")) > 0 {
		return nil, httpapi.BadRequest("bcc_header", "An encrypted message must not carry a Bcc header")
	}
	if len(hdr.Values("From")) != 1 || len(hdr.Values("Sender")) > 1 {
		return nil, httpapi.Invalid(map[string]string{"from": "The message must have exactly one From header."})
	}
	for _, k := range []string{"Content-Type", "Content-Transfer-Encoding", "Mime-Version"} {
		if len(hdr.Values(k)) > 1 {
			return nil, errNotPGPMIME
		}
	}
	mt, params, err := mime.ParseMediaType(hdr.Get("Content-Type"))
	if err != nil || mt != "multipart/encrypted" || !strings.EqualFold(params["protocol"], "application/pgp-encrypted") || params["boundary"] == "" {
		return nil, errNotPGPMIME
	}
	if cte := strings.ToLower(strings.TrimSpace(hdr.Get("Content-Transfer-Encoding"))); cte != "" && cte != "7bit" && cte != "8bit" {
		return nil, errNotPGPMIME
	}
	mr := multipart.NewReader(tp.R, params["boundary"])
	var parts int
	for {
		p, err := mr.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errNotPGPMIME
		}
		parts++
		ct, _, _ := mime.ParseMediaType(p.Header.Get("Content-Type"))
		body, err := io.ReadAll(io.LimitReader(p, int64(len(raw))+1))
		if err != nil {
			return nil, errNotPGPMIME
		}
		switch parts {
		case 1:
			if ct != "application/pgp-encrypted" || !bytes.Contains(body, []byte("Version: 1")) || len(bytes.TrimSpace(body)) > 64 {
				return nil, errNotPGPMIME
			}
		case 2:
			if ct != "application/octet-stream" {
				return nil, errNotPGPMIME
			}
			if err := checkEncryptedArmor(body); err != nil {
				return nil, errNotPGPMIME
			}
		default:
			return nil, errNotPGPMIME
		}
	}
	if parts != 2 {
		return nil, errNotPGPMIME
	}
	// The epilogue (after the closing boundary) is not read above: it must
	// not carry readable text either.
	closing := []byte("--" + params["boundary"] + "--")
	if i := bytes.LastIndex(raw, closing); i < 0 || len(bytes.TrimSpace(raw[i+len(closing):])) > 0 {
		return nil, errNotPGPMIME
	}
	return hdr, nil
}

// checkEncryptedArmor checks an armored OpenPGP message: session key
// packets (public-key or symmetric), then exactly one encrypted and
// integrity-protected data packet read to its end, then nothing.
func checkEncryptedArmor(body []byte) error {
	block, err := armor.Decode(bytes.NewReader(body))
	if err != nil || block.Type != "PGP MESSAGE" {
		return errNotPGPMIME
	}
	return checkEncryptedPackets(block.Body)
}

func checkEncryptedPackets(r io.Reader) error {
	keys, data := 0, false
	for {
		p, err := packet.Read(r)
		if err == io.EOF {
			break
		}
		if err != nil {
			return errNotPGPMIME
		}
		if data {
			return errNotPGPMIME // something after the encrypted data
		}
		switch d := p.(type) {
		case *packet.EncryptedKey, *packet.SymmetricKeyEncrypted:
			keys++
		case *packet.SymmetricallyEncrypted:
			if !d.IntegrityProtected {
				return errNotPGPMIME
			}
			if _, err := io.Copy(io.Discard, d.Contents); err != nil {
				return errNotPGPMIME
			}
			data = true
		case *packet.AEADEncrypted:
			if _, err := io.Copy(io.Discard, d.Contents); err != nil {
				return errNotPGPMIME
			}
			data = true
		default:
			return errNotPGPMIME
		}
	}
	if keys == 0 || !data {
		return errNotPGPMIME
	}
	return nil
}
