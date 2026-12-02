package inbound

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/emersion/go-smtp"

	"uplancemail/internal/smtpin"
)

// virusCheck streams the message to clamd (INSTREAM over TCP) when an
// address is configured (settings clamdAddr, default from
// UPLANCEMAIL_INBOUND_CLAMD_ADDR).
type virusCheck struct{ svc *service }

func (*virusCheck) Name() string { return "virus" }

func (c *virusCheck) CheckData(ctx context.Context, m *smtpin.Message) smtpin.Decision {
	set := c.svc.settings()
	if set.ClamdAddr == "" {
		return smtpin.Continue()
	}
	r, err := m.Open()
	if err == nil {
		var virus string
		virus, err = clamdScan(ctx, set.ClamdAddr, r)
		r.Close()
		if err == nil && virus != "" {
			c.svc.stats.inc(statVirus)
			c.svc.log.Info("virus found", "sid", m.Session.ID, "from", m.Session.MailFrom, "virus", virus)
			return c.svc.reject(554, smtp.EnhancedCode{5, 7, 1}, "Message contains a virus ("+comment(virus)+")")
		}
		if err == nil {
			m.AddHeader("X-Virus-Scanned", "clamav; clean")
			return smtpin.Continue()
		}
	}
	c.svc.log.Warn("virus scan failed", "sid", m.Session.ID, "clamd", set.ClamdAddr, "err", err)
	if set.VirusTempFailOnError {
		return c.svc.tempFail(451, smtp.EnhancedCode{4, 7, 0}, "Virus scanner temporarily unavailable, please retry")
	}
	m.AddHeader("X-Virus-Scanned", "clamav; error (not scanned)")
	return smtpin.Continue()
}

// clamdScan sends r to clamd with the INSTREAM command. It returns the
// signature name if clamd found something, "" if the stream is clean.
func clamdScan(ctx context.Context, addr string, r io.Reader) (string, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	deadline := time.Now().Add(2 * time.Minute)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	conn.SetDeadline(deadline)

	w := bufio.NewWriterSize(conn, 64<<10)
	if _, err := w.WriteString("zINSTREAM\x00"); err != nil {
		return "", err
	}
	buf := make([]byte, 32<<10)
	var size [4]byte
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			binary.BigEndian.PutUint32(size[:], uint32(n))
			w.Write(size[:])
			if _, err := w.Write(buf[:n]); err != nil {
				return "", fmt.Errorf("clamd write: %w", err) // e.g. clamd closed: size limit
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", rerr
		}
	}
	w.Write([]byte{0, 0, 0, 0})
	if err := w.Flush(); err != nil {
		return "", fmt.Errorf("clamd write: %w", err)
	}
	reply, err := bufio.NewReader(conn).ReadBytes(0)
	if err != nil && !(errors.Is(err, io.EOF) && len(reply) > 0) {
		return "", fmt.Errorf("clamd read: %w", err)
	}
	return parseClamdReply(string(bytes.TrimRight(reply, "\x00\r\n")))
}

// parseClamdReply interprets "stream: OK", "stream: <name> FOUND" and
// "<message> ERROR".
func parseClamdReply(s string) (string, error) {
	s = strings.TrimSpace(s)
	body := strings.TrimSpace(strings.TrimPrefix(s, "stream:"))
	switch {
	case body == "OK":
		return "", nil
	case strings.HasSuffix(body, " FOUND"):
		return strings.TrimSpace(strings.TrimSuffix(body, " FOUND")), nil
	case s == "":
		return "", errors.New("clamd: empty reply")
	default:
		return "", fmt.Errorf("clamd: %s", s)
	}
}
