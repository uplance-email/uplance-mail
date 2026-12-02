package imapserver

// QUOTA (RFC 9208). This file is not part of upstream go-imap; see
// ../README.md.

import (
	"sort"
	"strings"

	"github.com/emersion/go-imap/v2"

	"uplancemail/internal/third_party/goimap/internal/imapwire"
)

// QuotaResourceData is the usage and limit of a quota resource.
type QuotaResourceData struct {
	Type  imap.QuotaResourceType
	Usage int64
	Limit int64
}

// QuotaData is a quota root and its limited resources.
type QuotaData struct {
	Root      string
	Resources []QuotaResourceData
}

// SessionQuota is an IMAP session which supports QUOTA (RFC 9208) without
// QUOTASET.
//
// The supported resource types are advertised by adding the matching
// "QUOTA=RES-<type>" capabilities to Options.Caps.
type SessionQuota interface {
	Session

	// Authenticated state

	// GetQuota returns a quota root.
	GetQuota(root string) (*QuotaData, error)
	// GetQuotaRoot returns the quota roots of a mailbox.
	GetQuotaRoot(mailbox string) ([]QuotaData, error)
}

const quotaResourceCapPrefix = "QUOTA=RES-"

func (c *Conn) quotaSession() SessionQuota {
	if !c.server.options.caps().Has(imap.CapQuota) {
		return nil
	}
	sess, _ := c.session.(SessionQuota)
	return sess
}

func quotaResourceCaps(available imap.CapSet) []imap.Cap {
	var caps []imap.Cap
	for c := range available {
		if strings.HasPrefix(string(c), quotaResourceCapPrefix) {
			caps = append(caps, c)
		}
	}
	sort.Slice(caps, func(i, j int) bool { return caps[i] < caps[j] })
	return caps
}

func (c *Conn) handleGetQuota(dec *imapwire.Decoder) error {
	var root string
	if !dec.ExpectSP() || !dec.ExpectAString(&root) || !dec.ExpectCRLF() {
		return dec.Err()
	}
	if err := c.checkState(imap.ConnStateAuthenticated); err != nil {
		return err
	}
	sess := c.quotaSession()
	if sess == nil {
		return newClientBugError("QUOTA is not supported")
	}
	data, err := sess.GetQuota(root)
	if err != nil {
		return err
	}
	return c.writeQuota(data)
}

func (c *Conn) handleGetQuotaRoot(dec *imapwire.Decoder) error {
	var mailbox string
	if !dec.ExpectSP() || !dec.ExpectMailbox(&mailbox) || !dec.ExpectCRLF() {
		return dec.Err()
	}
	if err := c.checkState(imap.ConnStateAuthenticated); err != nil {
		return err
	}
	sess := c.quotaSession()
	if sess == nil {
		return newClientBugError("QUOTA is not supported")
	}
	roots, err := sess.GetQuotaRoot(mailbox)
	if err != nil {
		return err
	}
	if err := c.writeQuotaRoot(mailbox, roots); err != nil {
		return err
	}
	for i := range roots {
		if err := c.writeQuota(&roots[i]); err != nil {
			return err
		}
	}
	return nil
}

// handleSetQuota rejects SETQUOTA: QUOTASET is not offered.
func (c *Conn) handleSetQuota(dec *imapwire.Decoder) error {
	if c.quotaSession() == nil {
		return newClientBugError("QUOTA is not supported")
	}
	if err := c.checkState(imap.ConnStateAuthenticated); err != nil {
		return err
	}
	return &imap.Error{
		Type: imap.StatusResponseTypeNo,
		Code: imap.ResponseCodeNoPerm,
		Text: "Quotas cannot be changed over IMAP",
	}
}

func (c *Conn) writeQuotaRoot(mailbox string, roots []QuotaData) error {
	enc := newResponseEncoder(c)
	defer enc.end()
	enc.Atom("*").SP().Atom("QUOTAROOT").SP().Mailbox(mailbox)
	for _, root := range roots {
		enc.SP().String(root.Root)
	}
	return enc.CRLF()
}

func (c *Conn) writeQuota(data *QuotaData) error {
	enc := newResponseEncoder(c)
	defer enc.end()
	enc.Atom("*").SP().Atom("QUOTA").SP().String(data.Root).SP()
	listEnc := enc.BeginList()
	for _, res := range data.Resources {
		listEnc.Item().Atom(string(res.Type)).SP().Number64(res.Usage).SP().Number64(res.Limit)
	}
	listEnc.End()
	return enc.CRLF()
}
