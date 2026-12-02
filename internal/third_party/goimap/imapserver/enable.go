package imapserver

import (
	"github.com/emersion/go-imap/v2"
	"uplancemail/internal/third_party/goimap/internal"
	"uplancemail/internal/third_party/goimap/internal/imapwire"
)

func (c *Conn) handleEnable(dec *imapwire.Decoder) error {
	var requested []imap.Cap
	for dec.SP() {
		cap, err := internal.ExpectCap(dec)
		if err != nil {
			return err
		}
		requested = append(requested, cap)
	}
	if !dec.ExpectCRLF() {
		return dec.Err()
	}

	if err := c.checkState(imap.ConnStateAuthenticated); err != nil {
		return err
	}

	var enabled []imap.Cap
	for _, req := range requested {
		switch req {
		case imap.CapIMAP4rev2, imap.CapUTF8Accept:
			enabled = append(enabled, req)
		case imap.CapCondStore:
			if c.condStoreSession() != nil {
				enabled = append(enabled, req)
			}
		case imap.CapQResync:
			if c.qresyncSession() != nil {
				enabled = append(enabled, req)
			}
		}
	}

	condStore := false
	c.mutex.Lock()
	for _, e := range enabled {
		switch e {
		case imap.CapCondStore, imap.CapQResync:
			condStore = true // QRESYNC implies CONDSTORE
		default:
			c.enabled[e] = struct{}{}
		}
	}
	c.mutex.Unlock()

	if err := c.writeEnabled(enabled); err != nil {
		return err
	}

	if condStore {
		// Answers with HIGHESTMODSEQ if a mailbox is selected, so CONDSTORE
		// is enabled before QRESYNC.
		if err := c.enableCondStore(); err != nil {
			return err
		}
		c.mutex.Lock()
		for _, e := range enabled {
			if e == imap.CapQResync {
				c.enabled[e] = struct{}{}
			}
		}
		c.mutex.Unlock()
	}
	return nil
}

func (c *Conn) writeEnabled(enabled []imap.Cap) error {
	enc := newResponseEncoder(c)
	defer enc.end()
	enc.Atom("*").SP().Atom("ENABLED")
	for _, c := range enabled {
		enc.SP().Atom(string(c))
	}
	return enc.CRLF()
}
