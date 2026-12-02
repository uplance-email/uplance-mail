package billing_test

import (
	"context"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"sync"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// outbox stands in for the outbound module: it keeps the system mail
// billing sends (contract confirmations, receipts) for the tests to read.
type outbox struct {
	mu   sync.Mutex
	sent []sentMail
}

type sentMail struct {
	To      []string
	UserID  int64
	Subject string
	Body    string
}

func useOutbox(t *testing.T, env *apptest.Env) *outbox {
	t.Helper()
	o := &outbox{}
	env.App.Outbound.Set(o)
	return o
}

func (o *outbox) Submit(_ context.Context, sub submit.Submission) (submit.Receipt, error) {
	return o.keep(sub)
}

func (o *outbox) SubmitTx(_ context.Context, _ *store.Tx, sub submit.Submission) (submit.Receipt, error) {
	return o.keep(sub)
}

func (o *outbox) keep(sub submit.Submission) (submit.Receipt, error) {
	f, err := sub.Message.Open()
	if err != nil {
		return submit.Receipt{}, err
	}
	defer f.Close()
	m, err := mail.ReadMessage(f)
	if err != nil {
		return submit.Receipt{}, err
	}
	body, _ := io.ReadAll(quotedprintable.NewReader(m.Body))
	subject, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sent = append(o.sent, sentMail{To: sub.Rcpts, UserID: sub.UserID, Subject: subject, Body: strings.ReplaceAll(string(body), "\r\n", "\n")})
	return submit.Receipt{ID: int64(len(o.sent))}, nil
}

// to lists the messages sent to addr whose subject contains subject.
func (o *outbox) to(addr, subject string) []sentMail {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []sentMail
	for _, m := range o.sent {
		for _, r := range m.To {
			if strings.EqualFold(r, addr) && strings.Contains(m.Subject, subject) {
				out = append(out, m)
			}
		}
	}
	return out
}

func (o *outbox) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.sent)
}
