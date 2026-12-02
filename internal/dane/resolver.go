package dane

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Answer is the reply to one query: the records of the asked type (as raw
// RDATA; MX records parsed into MX instead) and the resolver's AD flag. An
// empty answer (NXDOMAIN or no data) is not an error.
type Answer struct {
	AD     bool
	Data   [][]byte
	MX     []*net.MX // qtype MX only (RDATA names may be compressed, so not in Data)
	Target string    // the name after following the answer's CNAME chain from the question; "" = no CNAME
}

// ErrServFail is a SERVFAIL answer. From a validating resolver it often
// means the records are bogus (failed DNSSEC validation).
var ErrServFail = errors.New("dane: resolver answered SERVFAIL")

// Resolver asks one question of a validating recursive resolver.
type Resolver interface {
	Query(ctx context.Context, name string, qtype uint16) (*Answer, error)
}

// Client talks to one recursive resolver directly, like
// internal/diagnostics does, because net.Resolver hides the AD flag. It
// must be a validating resolver the server trusts (normally unbound on
// 127.0.0.1): the AD flag is only as good as the path to it.
type Client struct {
	Server  string // host:port
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	Timeout time.Duration // per query; default 5 s
	// Untrusted: the AD flag of this resolver is ignored (every answer is
	// insecure), because the path to it is not known to be safe.
	Untrusted bool
}

var untrustedOnce sync.Once

// NewClient returns a client for server. An explicitly configured server
// (UPLANCEMAIL_OUTBOUND_DNS_SERVER / UPLANCEMAIL_INBOUND_DNS_SERVER) is
// trusted. With server "" it uses the first nameserver of /etc/resolv.conf
// (else 127.0.0.1:53), whose AD flag is only trusted when it is a loopback
// address: an AD bit from a remote resolver can be forged on the way.
func NewClient(server string) *Client {
	return newClient(server, ResolvConfServer)
}

func newClient(server string, resolvConf func() string) *Client {
	trusted := server != ""
	if server == "" {
		server = resolvConf()
	}
	if server == "" {
		server = "127.0.0.1"
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	if !trusted {
		trusted = isLoopback(server)
	}
	if !trusted {
		untrustedOnce.Do(func() {
			slog.Warn("dane: the resolver from resolv.conf is not on loopback; its DNSSEC (AD) answers are not trusted, so DANE does not apply. "+
				"Run a local validating resolver or set UPLANCEMAIL_OUTBOUND_DNS_SERVER / UPLANCEMAIL_INBOUND_DNS_SERVER", "server", server)
		})
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	return &Client{Server: server, Dial: d.DialContext, Untrusted: !trusted}
}

// isLoopback reports whether hostport is a loopback address.
func isLoopback(hostport string) bool {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(strings.Split(h, "%")[0])
	return err == nil && ip.IsLoopback()
}

// ResolvConfServer returns the first nameserver of /etc/resolv.conf as
// host:port, or "".
func ResolvConfServer() string {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			if ip, err := netip.ParseAddr(strings.Split(f[1], "%")[0]); err == nil {
				return net.JoinHostPort(ip.String(), "53")
			}
		}
	}
	return ""
}

// Query asks for name/qtype with the AD bit set (RFC 6840 5.7) and EDNS0.
func (c *Client) Query(ctx context.Context, name string, qtype uint16) (*Answer, error) {
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, fmt.Errorf("dane: bad name %q: %w", name, err)
	}
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true, AuthenticData: true})
	b.EnableCompression()
	_ = b.StartQuestions()
	if err := b.Question(dnsmessage.Question{Name: n, Type: dnsmessage.Type(qtype), Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	_ = b.StartAdditionals()
	var rh dnsmessage.ResourceHeader
	if err := rh.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
		return nil, err
	}
	if err := b.OPTResource(rh, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	msg, err := b.Finish()
	if err != nil {
		return nil, err
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw, err := c.exchange(ctx, "udp", msg, id)
	if err != nil {
		return nil, err
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return nil, err
	}
	if hdr.Truncated {
		if raw, err = c.exchange(ctx, "tcp", msg, id); err != nil {
			return nil, err
		}
		if hdr, err = p.Start(raw); err != nil {
			return nil, err
		}
	}
	a, err := parse(&p, hdr, name, qtype)
	if a != nil && c.Untrusted {
		a.AD = false
	}
	return a, err
}

func (c *Client) exchange(ctx context.Context, network string, msg []byte, id uint16) ([]byte, error) {
	conn, err := c.Dial(ctx, network, c.Server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if network == "tcp" {
		buf := make([]byte, 2+len(msg))
		binary.BigEndian.PutUint16(buf, uint16(len(msg)))
		copy(buf[2:], msg)
		if _, err := conn.Write(buf); err != nil {
			return nil, err
		}
		var l [2]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return nil, err
		}
		out := make([]byte, binary.BigEndian.Uint16(l[:]))
		_, err := io.ReadFull(conn, out)
		return out, err
	}
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 2 && binary.BigEndian.Uint16(buf) == id {
			return buf[:n], nil
		}
	}
}

func parse(p *dnsmessage.Parser, hdr dnsmessage.Header, qname string, qtype uint16) (*Answer, error) {
	switch hdr.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return &Answer{AD: hdr.AuthenticData}, nil
	case dnsmessage.RCodeServerFailure:
		return nil, ErrServFail
	default:
		return nil, fmt.Errorf("dane: resolver answered %s", strings.TrimPrefix(hdr.RCode.String(), "RCode"))
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, err
	}
	ans := &Answer{AD: hdr.AuthenticData}
	cnames := map[string]string{}
	for {
		h, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch {
		case h.Type == dnsmessage.TypeCNAME && qtype != uint16(dnsmessage.TypeCNAME):
			r, err := p.CNAMEResource()
			if err != nil {
				return nil, err
			}
			cnames[canon(h.Name.String())] = canon(r.CNAME.String())
		case uint16(h.Type) != qtype:
			if err := p.SkipAnswer(); err != nil {
				return nil, err
			}
		case qtype == TypeMX:
			r, err := p.MXResource()
			if err != nil {
				return nil, err
			}
			ans.MX = append(ans.MX, &net.MX{Host: r.MX.String(), Pref: r.Pref})
		default:
			r, err := p.UnknownResource()
			if err != nil {
				return nil, err
			}
			ans.Data = append(ans.Data, r.Data)
		}
	}
	// Follow the chain from the question (bounded, loops end it).
	for n, i := canon(qname), 0; i < 8; i++ {
		t, ok := cnames[n]
		if !ok {
			break
		}
		ans.Target, n = t, t
	}
	return ans, nil
}

// canon lower-cases a DNS name and drops the trailing dot.
func canon(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

// TypeMX is the DNS RR type number of MX.
const TypeMX uint16 = 15

// LookupTLSA returns the TLSA records at name and whether the answer was
// DNSSEC-validated. Records that do not parse are dropped.
func LookupTLSA(ctx context.Context, r Resolver, name string) (recs []TLSA, secure bool, err error) {
	a, err := r.Query(ctx, name, TypeTLSA)
	if err != nil {
		return nil, false, err
	}
	for _, d := range a.Data {
		if t, err := ParseRData(d); err == nil {
			recs = append(recs, t)
		}
	}
	return recs, a.AD, nil
}

// Secure reports whether the answer for name/qtype (also an empty one, an
// authenticated denial) carries the AD flag.
func Secure(ctx context.Context, r Resolver, name string, qtype uint16) (bool, error) {
	a, err := r.Query(ctx, name, qtype)
	if err != nil {
		return false, err
	}
	return a.AD, nil
}
