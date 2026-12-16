package outbound

import (
	"bufio"
	"context"
	"io"
	"net/mail"
	"strings"

	"github.com/emersion/go-message/textproto"

	"uplancemail/internal/store"
)

// Internationalized email (RFC 6531/6532): an address with a UTF-8 local
// part travels only with SMTPUTF8. A transaction needs it when its envelope
// has such an address, or when the message carries one raw in an address
// field (RFC 6532: an addr-spec is never an encoded-word). A server that
// does not offer SMTPUTF8 gets nothing: there is no downgrade (RFC 6530
// leaves it out), so those recipients fail for good with X.6.7 (envelope)
// or X.6.9 (header). Mail without such an address goes out exactly as
// before, without the parameter.

// eaiNeed says why a transaction needs SMTPUTF8.
type eaiNeed uint8

const (
	eaiNone     eaiNeed = iota
	eaiHeader           // an address field of the message
	eaiEnvelope         // MAIL FROM or a RCPT TO
)

// eaiEnvelopeNeed is eaiEnvelope when from or one of rcpts has a UTF-8
// local part, else hdr (what the message's header needs).
func eaiEnvelopeNeed(from string, rcpts []string, hdr eaiNeed) eaiNeed {
	if store.UTF8LocalPart(from) {
		return eaiEnvelope
	}
	for _, r := range rcpts {
		if store.UTF8LocalPart(r) {
			return eaiEnvelope
		}
	}
	return hdr
}

// eaiRefused is the outcome for every recipient of a transaction that
// needs SMTPUTF8 at a server without it. It is our verdict, not the
// server's, and not the sender's doing (eai: no bounce flag).
func eaiRefused(need eaiNeed, host string) outcome {
	o := permFail("5.6.7", "The recipient's mail server (%s) does not support international addresses (SMTPUTF8), "+
		"so mail to an address with non-ASCII letters before the @ cannot be delivered there", host)
	if need == eaiHeader {
		o = permFail("5.6.9", "The recipient's mail server (%s) does not support international addresses (SMTPUTF8), "+
			"which this message has in its address fields", host)
	}
	o.remoteMTA, o.eai = host, true
	return o
}

// eaiAddressFields are the header fields whose addresses decide whether a
// message needs SMTPUTF8.
var eaiAddressFields = []string{"From", "Sender", "Reply-To", "To", "Cc", "Bcc",
	"Resent-From", "Resent-Sender", "Resent-To", "Resent-Cc", "Resent-Bcc"}

// headerNeedsUTF8 reports whether an address field of h has an addr-spec
// with a UTF-8 local part. Other 8-bit text (a raw UTF-8 subject some
// clients write) does not count: such mail went out without SMTPUTF8
// before and still does.
func headerNeedsUTF8(h textproto.Header) bool {
	for _, k := range eaiAddressFields {
		for _, v := range h.Values(k) {
			if isASCII(v) {
				continue
			}
			if list, err := mail.ParseAddressList(v); err == nil {
				for _, a := range list {
					if store.UTF8LocalPart(a.Address) {
						return true
					}
				}
				continue
			}
			// Unparseable: look at every word with an @ in it, as a
			// receiver's parser might.
			for _, w := range strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(" \t\r\n<>,;:\"()", r) }) {
				if strings.Contains(w, "@") && store.UTF8LocalPart(w) {
					return true
				}
			}
		}
	}
	return false
}

// messageEAINeed reads the queued message's header: eaiHeader when it
// needs SMTPUTF8. A header that cannot be read needs nothing (it is sent
// as it is, as before).
func (q *Queue) messageEAINeed(ctx context.Context, m *qmessage) eaiNeed {
	f, err := q.st.OpenBlob(ctx, m.BlobID)
	if err != nil {
		return eaiNone
	}
	defer f.Close()
	h, err := textproto.ReadHeader(bufio.NewReader(io.LimitReader(f, 1<<20)))
	if err != nil || !headerNeedsUTF8(h) {
		return eaiNone
	}
	return eaiHeader
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
