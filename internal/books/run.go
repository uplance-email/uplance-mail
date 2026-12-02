package books

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"strings"
	"time"

	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

type attachment struct {
	Name string
	Data []byte
}

// senderDomain: the platform domain of the web app's host, else the first
// verified platform domain (its DKIM key signs system mail), else the host
// name (as billing's system mail).
func (s *service) senderDomain(ctx context.Context) string {
	if name := s.st.SystemSenderDomain(ctx, s.a.Cfg.PublicURLHost()); name != "" {
		return name
	}
	if s.a.Cfg.Hostname != "" {
		return s.a.Cfg.Hostname
	}
	return "localhost"
}

// reportMail is a system message with a plain-text body and CSV attachments.
func (s *service) reportMail(ctx context.Context, to, subject, body string, files []attachment) []byte {
	dom := s.senderDomain(ctx)
	var rnd [12]byte
	_, _ = rand.Read(rnd[:])
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	fmt.Fprintf(&b, "From: %s <noreply@%s>\r\n", mime.QEncoding.Encode("utf-8", "Uplance Mail"), dom)
	fmt.Fprintf(&b, "To: <%s>\r\n", to)
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subject))
	fmt.Fprintf(&b, "Date: %s\r\n", s.now().UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", hex.EncodeToString(rnd[:]), dom)
	b.WriteString("Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n")
	fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=%q\r\n\r\n", mw.Boundary())
	h := textproto.MIMEHeader{}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Content-Transfer-Encoding", "quoted-printable")
	pw, _ := mw.CreatePart(h)
	qp := quotedprintable.NewWriter(pw)
	_, _ = qp.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n")))
	_ = qp.Close()
	for _, f := range files {
		h := textproto.MIMEHeader{}
		h.Set("Content-Type", mime.FormatMediaType("text/csv", map[string]string{"charset": "utf-8", "name": f.Name}))
		h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": f.Name}))
		h.Set("Content-Transfer-Encoding", "base64")
		pw, _ := mw.CreatePart(h)
		enc := base64.StdEncoding.EncodeToString(f.Data)
		for len(enc) > 76 {
			_, _ = io.WriteString(pw, enc[:76]+"\r\n")
			enc = enc[76:]
		}
		_, _ = io.WriteString(pw, enc+"\r\n")
	}
	_ = mw.Close()
	return b.Bytes()
}

// mailTx queues a system message into the owner's own mailbox inside tx.
func (s *service) mailTx(ctx context.Context, tx *store.Tx, owner *store.User, subject, body string, atts []attachment) error {
	p, err := s.st.PrepareMessage(ctx, bytes.NewReader(s.reportMail(ctx, owner.Email, subject, body, atts)))
	if err != nil {
		return err
	}
	defer p.Close()
	_, err = s.a.Outbound.SubmitTx(ctx, tx, submit.Submission{Kind: submit.KindSystem, UserID: owner.ID, MailFrom: "",
		Rcpts: []string{owner.Email}, Message: p, Source: "books"})
	return err
}

// mailNow is mailTx outside a transaction.
func (s *service) mailNow(ctx context.Context, owner *store.User, subject, body string) error {
	p, err := s.st.PrepareMessage(ctx, bytes.NewReader(s.reportMail(ctx, owner.Email, subject, body, nil)))
	if err != nil {
		return err
	}
	defer p.Close()
	_, err = s.a.Outbound.Submit(ctx, submit.Submission{Kind: submit.KindSystem, UserID: owner.ID, MailFrom: "",
		Rcpts: []string{owner.Email}, Message: p, Source: "books"})
	return err
}
