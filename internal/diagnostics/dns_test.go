package diagnostics

import (
	"context"
	"errors"
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// udpDNS answers queries on a loopback UDP socket from a builder function.
func udpDNS(t *testing.T, answer func(q dnsmessage.Question, b *dnsmessage.Builder, h *dnsmessage.Header)) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			if !h.AuthenticData {
				t.Error("query without AD bit")
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			rh := dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true}
			// The builder needs the final header up front: let answer decide flags first.
			probe := dnsmessage.NewBuilder(nil, rh)
			answer(q, &probe, &rh)
			b := dnsmessage.NewBuilder(nil, rh)
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			answer(q, &b, nil)
			out, err := b.Finish()
			if err != nil {
				t.Error(err)
				continue
			}
			_, _ = pc.WriteTo(out, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestDNSClient(t *testing.T) {
	addr := udpDNS(t, func(q dnsmessage.Question, b *dnsmessage.Builder, h *dnsmessage.Header) {
		name := q.Name.String()
		if h != nil { // header pass
			switch name {
			case "nx.test.":
				h.RCode = dnsmessage.RCodeNameError
			case "bogus.test.":
				h.RCode = dnsmessage.RCodeServerFailure
			case "signed.test.":
				h.AuthenticData = true
			}
			return
		}
		rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}
		switch {
		case name == "signed.test." && q.Type == dnsmessage.TypeA:
			_ = b.AResource(rh, dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}})
		case name == "mx.test." && q.Type == dnsmessage.TypeMX:
			_ = b.MXResource(rh, dnsmessage.MXResource{Pref: 20, MX: dnsmessage.MustNewName("b.mx.test.")})
			_ = b.MXResource(rh, dnsmessage.MXResource{Pref: 10, MX: dnsmessage.MustNewName("a.mx.test.")})
		case name == "txt.test." && q.Type == dnsmessage.TypeTXT:
			_ = b.TXTResource(rh, dnsmessage.TXTResource{TXT: []string{"v=spf1 ", "-all"}})
		case name == "caa.test." && uint16(q.Type) == TypeCAA:
			data := append([]byte{0, 5}, []byte("issueletsencrypt.org")...)
			_ = b.UnknownResource(rh, dnsmessage.UnknownResource{Type: dnsmessage.Type(TypeCAA), Data: data})
		}
	})
	d := dnsx{&dnsClient{server: addr, dial: (&net.Dialer{}).DialContext}}
	ctx := context.Background()

	a, err := d.r.Query(ctx, "signed.test", TypeA)
	if err != nil || !a.AD || len(a.RRs) != 1 || a.RRs[0].Text != "192.0.2.1" {
		t.Fatalf("A: %+v %v", a, err)
	}
	if a, err := d.r.Query(ctx, "nx.test", TypeA); err != nil || !a.NX {
		t.Errorf("NX: %+v %v", a, err)
	}
	if _, err := d.r.Query(ctx, "bogus.test", TypeA); !errors.Is(err, ErrServFail) {
		t.Errorf("SERVFAIL: %v", err)
	}
	mx, err := d.MX(ctx, "mx.test")
	if err != nil || len(mx) != 2 || mx[0].Host != "a.mx.test" || mx[0].Pref != 10 {
		t.Errorf("MX: %+v %v", mx, err)
	}
	txt, err := d.TXT(ctx, "txt.test")
	if err != nil || len(txt) != 1 || txt[0] != "v=spf1 -all" {
		t.Errorf("TXT: %q %v", txt, err)
	}
	c, err := d.r.Query(ctx, "caa.test", TypeCAA)
	if err != nil || len(c.RRs) != 1 || c.RRs[0].Tag != "issue" || c.RRs[0].Text != "letsencrypt.org" {
		t.Errorf("CAA: %+v %v", c, err)
	}
	if a, err := d.r.Query(ctx, "empty.test", TypeA); err != nil || !a.NX {
		t.Errorf("empty: %+v %v", a, err)
	}
}
