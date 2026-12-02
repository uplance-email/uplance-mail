package diagnostics

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DNS record types the checks query.
const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypePTR   uint16 = 12
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeCAA   uint16 = 257
)

// RR is one answer record, reduced to what the checks need.
type RR struct {
	Type uint16
	// Text is the address (A/AAAA), target host without trailing dot
	// (MX/PTR/CNAME/NS), the joined character strings (TXT) or the value (CAA).
	Text string
	Pref uint16 // MX preference
	Flag uint8  // CAA flags
	Tag  string // CAA tag (issue, issuewild, iodef)
}

// Answer is the reply to one query. NX is true for NXDOMAIN and for an
// empty answer (no records of the type); both are a nil error. AD is the
// resolver's "authenticated data" flag (DNSSEC validated).
type Answer struct {
	NX  bool
	AD  bool
	RRs []RR
}

// Resolver asks one question. Errors mean the lookup itself failed
// (timeout, SERVFAIL, REFUSED, offline), not that the name is missing.
type Resolver interface {
	Query(ctx context.Context, name string, qtype uint16) (*Answer, error)
}

// ErrOffline is returned by every network operation in offline mode.
var ErrOffline = errors.New("network checks are disabled (offline mode)")

// ErrServFail is a SERVFAIL answer (often: DNSSEC validation failed).
var ErrServFail = errors.New("SERVFAIL")

type offlineResolver struct{}

func (offlineResolver) Query(context.Context, string, uint16) (*Answer, error) {
	return nil, ErrOffline
}

// dnsClient talks to one recursive resolver directly so that it can read
// the AD flag and CAA records, which net.Resolver hides.
type dnsClient struct {
	server string // host:port
	dial   func(ctx context.Context, network, addr string) (net.Conn, error)
}

// resolvConfServer returns the first nameserver of /etc/resolv.conf.
func resolvConfServer() string {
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

func withPort(server string) string {
	if _, _, err := net.SplitHostPort(server); err != nil {
		return net.JoinHostPort(server, "53")
	}
	return server
}

func fqdn(name string) string {
	name = strings.TrimSpace(name)
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}

func trimDot(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }

func (c *dnsClient) Query(ctx context.Context, name string, qtype uint16) (*Answer, error) {
	n, err := dnsmessage.NewName(fqdn(name))
	if err != nil {
		return nil, fmt.Errorf("bad name %q: %w", name, err)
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
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := c.exchange(ctx, "udp", msg, id)
	if err != nil {
		return nil, err
	}
	var hdr dnsmessage.Header
	var p dnsmessage.Parser
	if hdr, err = p.Start(raw); err != nil {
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
	return parseAnswer(&p, hdr, qtype)
}

func (c *dnsClient) exchange(ctx context.Context, network string, msg []byte, id uint16) ([]byte, error) {
	conn, err := c.dial(ctx, network, c.server)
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

func parseAnswer(p *dnsmessage.Parser, hdr dnsmessage.Header, qtype uint16) (*Answer, error) {
	switch hdr.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return &Answer{NX: true, AD: hdr.AuthenticData}, nil
	case dnsmessage.RCodeServerFailure:
		return nil, ErrServFail
	default:
		return nil, fmt.Errorf("resolver answered %s", strings.TrimPrefix(hdr.RCode.String(), "RCode"))
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, err
	}
	ans := &Answer{AD: hdr.AuthenticData}
	for {
		h, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, err
		}
		if uint16(h.Type) != qtype {
			if err := p.SkipAnswer(); err != nil {
				return nil, err
			}
			continue
		}
		rr := RR{Type: qtype}
		switch h.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return nil, err
			}
			rr.Text = netip.AddrFrom4(r.A).String()
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return nil, err
			}
			rr.Text = netip.AddrFrom16(r.AAAA).String()
		case dnsmessage.TypeMX:
			r, err := p.MXResource()
			if err != nil {
				return nil, err
			}
			rr.Text, rr.Pref = trimDot(r.MX.String()), r.Pref
		case dnsmessage.TypePTR:
			r, err := p.PTRResource()
			if err != nil {
				return nil, err
			}
			rr.Text = trimDot(r.PTR.String())
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return nil, err
			}
			rr.Text = trimDot(r.CNAME.String())
		case dnsmessage.TypeNS:
			r, err := p.NSResource()
			if err != nil {
				return nil, err
			}
			rr.Text = trimDot(r.NS.String())
		case dnsmessage.TypeTXT:
			r, err := p.TXTResource()
			if err != nil {
				return nil, err
			}
			rr.Text = strings.Join(r.TXT, "")
		default:
			r, err := p.UnknownResource()
			if err != nil {
				return nil, err
			}
			if qtype == TypeCAA {
				d := r.Data
				if len(d) < 2 || len(d) < 2+int(d[1]) {
					continue
				}
				rr.Flag, rr.Tag, rr.Text = d[0], strings.ToLower(string(d[2:2+int(d[1])])), string(d[2+int(d[1]):])
			} else {
				rr.Text = fmt.Sprintf("%x", r.Data)
			}
		}
		ans.RRs = append(ans.RRs, rr)
	}
	ans.NX = len(ans.RRs) == 0
	return ans, nil
}

// dnsx wraps a Resolver with typed helpers.
type dnsx struct{ r Resolver }

func (d dnsx) texts(ctx context.Context, name string, qtype uint16) ([]string, error) {
	a, err := d.r.Query(ctx, name, qtype)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, rr := range a.RRs {
		out = append(out, rr.Text)
	}
	return out, nil
}

func (d dnsx) TXT(ctx context.Context, name string) ([]string, error) {
	return d.texts(ctx, name, TypeTXT)
}

type mxRec struct {
	Host string
	Pref uint16
}

func (d dnsx) MX(ctx context.Context, name string) ([]mxRec, error) {
	a, err := d.r.Query(ctx, name, TypeMX)
	if err != nil {
		return nil, err
	}
	out := []mxRec{}
	for _, rr := range a.RRs {
		out = append(out, mxRec{Host: rr.Text, Pref: rr.Pref})
	}
	// Lowest preference first, stable by name.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && (out[j].Pref < out[j-1].Pref || out[j].Pref == out[j-1].Pref && out[j].Host < out[j-1].Host); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, nil
}

// IPs returns the A and AAAA addresses of host (IPv4 first).
func (d dnsx) IPs(ctx context.Context, host string) ([]netip.Addr, error) {
	var out []netip.Addr
	var firstErr error
	for _, t := range []uint16{TypeA, TypeAAAA} {
		v, err := d.texts(ctx, host, t)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, s := range v {
			if ip, err := netip.ParseAddr(s); err == nil {
				out = append(out, ip)
			}
		}
	}
	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

// PTR returns the reverse names of ip.
func (d dnsx) PTR(ctx context.Context, ip netip.Addr) ([]string, error) {
	return d.texts(ctx, reverseName(ip, "in-addr.arpa", "ip6.arpa"), TypePTR)
}

// reverseName is the PTR / DNSBL query name of ip under the given zones.
func reverseName(ip netip.Addr, zone4, zone6 string) string {
	ip = ip.Unmap()
	var b strings.Builder
	if ip.Is4() {
		a := ip.As4()
		fmt.Fprintf(&b, "%d.%d.%d.%d.%s", a[3], a[2], a[1], a[0], zone4)
		return b.String()
	}
	a := ip.As16()
	const hex = "0123456789abcdef"
	for i := 15; i >= 0; i-- {
		b.WriteByte(hex[a[i]&0xf])
		b.WriteByte('.')
		b.WriteByte(hex[a[i]>>4])
		b.WriteByte('.')
	}
	b.WriteString(zone6)
	return b.String()
}

// spfResolver adapts a Resolver to blitiri.com.ar/go/spf.DNSResolver.
type spfResolver struct{ d dnsx }

func notFoundErr(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (s spfResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	v, err := s.d.TXT(ctx, name)
	if err == nil && len(v) == 0 {
		return nil, notFoundErr(name)
	}
	return v, wrapTemp(name, err)
}

func (s spfResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	v, err := s.d.MX(ctx, name)
	if err != nil {
		return nil, wrapTemp(name, err)
	}
	if len(v) == 0 {
		return nil, notFoundErr(name)
	}
	out := make([]*net.MX, len(v))
	for i, m := range v {
		out[i] = &net.MX{Host: m.Host + ".", Pref: m.Pref}
	}
	return out, nil
}

func (s spfResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	v, err := s.d.IPs(ctx, host)
	if err != nil {
		return nil, wrapTemp(host, err)
	}
	if len(v) == 0 {
		return nil, notFoundErr(host)
	}
	out := make([]net.IPAddr, len(v))
	for i, ip := range v {
		out[i] = net.IPAddr{IP: net.IP(ip.AsSlice())}
	}
	return out, nil
}

func (s spfResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return nil, err
	}
	v, err := s.d.PTR(ctx, ip)
	if err != nil {
		return nil, wrapTemp(addr, err)
	}
	if len(v) == 0 {
		return nil, notFoundErr(addr)
	}
	for i := range v {
		v[i] += "."
	}
	return v, nil
}

func wrapTemp(name string, err error) error {
	if err == nil {
		return nil
	}
	return &net.DNSError{Err: err.Error(), Name: name, IsTemporary: true}
}

// FakeDNS is an in-memory zone for tests. Names are case-insensitive and
// matched without the trailing dot. A name with no records of the asked type
// answers NX; Fail makes a name's lookups fail; Secure sets the AD flag.
type FakeDNS struct {
	mu     sync.Mutex
	recs   map[string][]RR
	fail   map[string]error
	secure map[string]bool
	// Queries counts lookups by "name/type" (for assertions).
	Queries map[string]int
}

func NewFakeDNS() *FakeDNS {
	return &FakeDNS{recs: map[string][]RR{}, fail: map[string]error{}, secure: map[string]bool{}, Queries: map[string]int{}}
}

func fkey(name string, t uint16) string { return fmt.Sprintf("%s/%d", trimDot(name), t) }

// Add appends records of type t at name.
func (f *FakeDNS) Add(name string, t uint16, rrs ...RR) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, rr := range rrs {
		rr.Type = t
		f.recs[fkey(name, t)] = append(f.recs[fkey(name, t)], rr)
	}
}

// Set replaces the records of type t at name.
func (f *FakeDNS) Set(name string, t uint16, rrs ...RR) {
	f.mu.Lock()
	delete(f.recs, fkey(name, t))
	f.mu.Unlock()
	f.Add(name, t, rrs...)
}

func (f *FakeDNS) TXT(name string, v ...string) {
	for _, s := range v {
		f.Add(name, TypeTXT, RR{Text: s})
	}
}

func (f *FakeDNS) A(name string, ips ...string) {
	for _, s := range ips {
		t := TypeA
		if strings.Contains(s, ":") {
			t = TypeAAAA
		}
		f.Add(name, t, RR{Text: s})
	}
}

func (f *FakeDNS) MX(name string, pref uint16, host string) {
	f.Add(name, TypeMX, RR{Text: host, Pref: pref})
}

func (f *FakeDNS) PTR(ip, name string) {
	f.Add(reverseName(netip.MustParseAddr(ip), "in-addr.arpa", "ip6.arpa"), TypePTR, RR{Text: name})
}

// Fail makes every lookup of name (any type) return err.
func (f *FakeDNS) Fail(name string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail[trimDot(name)] = err
}

// FailType makes lookups of name with type t return err.
func (f *FakeDNS) FailType(name string, t uint16, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail[fkey(name, t)] = err
}

// Secure sets the AD flag on answers for name.
func (f *FakeDNS) Secure(name string, ad bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.secure[trimDot(name)] = ad
}

func (f *FakeDNS) Query(_ context.Context, name string, t uint16) (*Answer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Queries[fkey(name, t)]++
	if err := f.fail[trimDot(name)]; err != nil {
		return nil, err
	}
	if err := f.fail[fkey(name, t)]; err != nil {
		return nil, err
	}
	rrs := append([]RR(nil), f.recs[fkey(name, t)]...)
	return &Answer{NX: len(rrs) == 0, AD: f.secure[trimDot(name)], RRs: rrs}, nil
}
