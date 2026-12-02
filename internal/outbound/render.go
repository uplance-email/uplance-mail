package outbound

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-message/textproto"
	"github.com/emersion/go-msgauth/dkim"

	"uplancemail/internal/dkimkeys"
	"uplancemail/internal/domains/mailsec"
	"uplancemail/internal/store"
)

// readHeader parses the header block of a prepared message.
func readHeader(p *store.Prepared) (textproto.Header, error) {
	f, err := p.Open()
	if err != nil {
		return textproto.Header{}, err
	}
	defer f.Close()
	h, err := textproto.ReadHeader(bufio.NewReader(io.LimitReader(f, 1<<20)))
	if err != nil {
		// A header we cannot parse is still sent unchanged; it just has no
		// fields we could detect.
		return textproto.Header{}, nil
	}
	return h, nil
}

// writeRendered writes the message as it leaves the queue: prefix (trace
// fields), the fields the queue added (Date, Message-ID), then the original
// header without Bcc, then the body; all with CRLF line endings.
func writeRendered(w io.Writer, prefix, added string, original io.Reader) error {
	cw := &crlfWriter{w: w}
	if _, err := io.WriteString(cw, prefix+added); err != nil {
		return err
	}
	br := bufio.NewReaderSize(original, 64<<10)
	// Peek so a message without any header still renders as is.
	h, err := textproto.ReadHeader(br)
	if err != nil {
		return fmt.Errorf("outbound: unparseable message header: %w", err)
	}
	h.Del("Bcc")
	h.Del("Resent-Bcc")
	if err := textproto.WriteHeader(cw, h); err != nil {
		return err
	}
	if _, err := io.Copy(cw, br); err != nil {
		return err
	}
	return cw.flush()
}

// crlfWriter turns bare LF (and lone CR) into CRLF, so the bytes we sign are
// the bytes the SMTP layer sends.
type crlfWriter struct {
	w      io.Writer
	lastCR bool
	buf    []byte
}

func (c *crlfWriter) Write(p []byte) (int, error) {
	c.buf = c.buf[:0]
	for _, b := range p {
		switch {
		case b == '\n' && !c.lastCR:
			c.buf = append(c.buf, '\r', '\n')
		case b != '\n' && c.lastCR:
			c.buf = append(c.buf, '\n', b)
		default:
			c.buf = append(c.buf, b)
		}
		c.lastCR = b == '\r'
	}
	if _, err := c.w.Write(c.buf); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *crlfWriter) flush() error {
	if c.lastCR {
		c.lastCR = false
		_, err := c.w.Write([]byte{'\n'})
		return err
	}
	return nil
}

// dkimHeaders are the signed fields (RFC 6376 5.4.1). Listing From and
// Subject once more than they occur ("oversigning") stops a second instance
// from being added in transit.
var dkimHeaders = []string{"From", "From", "Sender", "Reply-To", "Subject", "Subject", "Date", "Message-ID", "To", "Cc",
	"MIME-Version", "Content-Type", "Content-Transfer-Encoding", "In-Reply-To", "References",
	"List-Unsubscribe", "List-Unsubscribe-Post", "Autocrypt"}

// signingKey is a parsed DKIM key for one domain.
type signingKey struct {
	domain, selector string
	domainID         int64
	signer           crypto.Signer
}

// keyCache avoids parsing PEM keys for every message.
type keyCache struct {
	mu   sync.Mutex
	keys map[string]keyEntry // by domain
}

type keyEntry struct {
	pem     string
	key     *signingKey
	at      time.Time
	extra   []*signingKey // active Ed25519 keys (mailsec.ExtraSigningKeys)
	extraAt time.Time     // when extra was loaded; zero = not yet
}

// extraTTL is how long the Ed25519 keys of a domain are cached. An
// activation always changes the RSA key too, which drops the cache at once.
const extraTTL = 5 * time.Minute

// signingKeyFor finds the DKIM key for the first of the candidate domains
// (or one of their parents) that has one.
func (q *Queue) signingKeyFor(ctx context.Context, candidates ...string) *signingKey {
	tried := map[string]bool{}
	for _, c := range candidates {
		for d := c; d != "" && strings.Contains(d, "."); {
			if !tried[d] {
				tried[d] = true
				if k := q.keyForDomain(ctx, d); k != nil {
					return k
				}
			}
			i := strings.IndexByte(d, '.')
			d = d[i+1:]
		}
	}
	return nil
}

func (q *Queue) keyForDomain(ctx context.Context, name string) *signingKey {
	d, err := q.st.DomainByName(ctx, name)
	if err != nil || !d.Verified() || d.DKIMPrivateKey == "" || d.DKIMSelector == "" {
		return nil
	}
	q.keys.mu.Lock()
	defer q.keys.mu.Unlock()
	if q.keys.keys == nil {
		q.keys.keys = map[string]keyEntry{}
	}
	if e, ok := q.keys.keys[name]; ok && e.pem == d.DKIMPrivateKey && e.key != nil && e.key.selector == d.DKIMSelector {
		return e.key
	}
	signer, err := dkimkeys.Parse(d.DKIMPrivateKey)
	if err != nil {
		q.log.Warn("unusable DKIM key", "domain", name, "err", err)
		return nil
	}
	k := &signingKey{domain: d.Name, selector: d.DKIMSelector, domainID: d.ID, signer: signer}
	q.keys.keys[name] = keyEntry{pem: d.DKIMPrivateKey, key: k, at: q.now()}
	return k
}

// extraKeys returns the Ed25519 keys that sign next to k (RFC 8463 dual
// signing, enabled per domain by a DKIM rotation with Ed25519; see
// internal/domains/dkimrotate.go). Lookup problems mean "none": the RSA
// signature alone is what every receiver checks anyway.
func (q *Queue) extraKeys(ctx context.Context, k *signingKey) []*signingKey {
	q.keys.mu.Lock()
	e, ok := q.keys.keys[k.domain]
	if ok && e.key == k && !e.extraAt.IsZero() && q.now().Sub(e.extraAt) < extraTTL {
		q.keys.mu.Unlock()
		return e.extra
	}
	q.keys.mu.Unlock()
	list, err := mailsec.ExtraSigningKeys(ctx, q.st, k.domainID)
	if err != nil {
		q.log.Debug("no extra DKIM keys", "domain", k.domain, "err", err)
	}
	var extra []*signingKey
	for _, x := range list {
		signer, err := dkimkeys.Parse(x.PrivateKey)
		if err != nil {
			q.log.Warn("unusable Ed25519 DKIM key", "domain", k.domain, "selector", x.Selector, "err", err)
			continue
		}
		if _, ok := signer.Public().(ed25519.PublicKey); !ok {
			continue
		}
		extra = append(extra, &signingKey{domain: k.domain, selector: x.Selector, domainID: k.domainID, signer: signer})
	}
	q.keys.mu.Lock()
	if e, ok := q.keys.keys[k.domain]; ok && e.key == k {
		e.extra, e.extraAt = extra, q.now()
		q.keys.keys[k.domain] = e
	}
	q.keys.mu.Unlock()
	return extra
}

// dkimSign computes a DKIM-Signature field (with trailing CRLF) over the
// message produced by render.
func dkimSign(k *signingKey, render func(io.Writer) error) (string, error) {
	s, err := dkim.NewSigner(&dkim.SignOptions{Domain: k.domain, Selector: k.selector, Signer: k.signer, Hash: crypto.SHA256,
		HeaderCanonicalization: dkim.CanonicalizationRelaxed, BodyCanonicalization: dkim.CanonicalizationRelaxed,
		HeaderKeys: dkimHeaders})
	if err != nil {
		return "", err
	}
	if err := render(s); err != nil {
		s.Close()
		return "", err
	}
	if err := s.Close(); err != nil {
		return "", err
	}
	sig := s.Signature()
	if sig == "" {
		return "", errors.New("outbound: empty DKIM signature")
	}
	return sig, nil
}
