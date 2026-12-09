package mobiletun

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func query(name string, t dnsmessage.Type) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 77, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: t, Class: dnsmessage.ClassINET})
	out, _ := b.Finish()
	return out
}

func answer(q []byte, ip [4]byte) []byte {
	var p dnsmessage.Parser
	hdr, _ := p.Start(q)
	qs, _ := p.AllQuestions()
	hdr.Response = true
	b := dnsmessage.NewBuilder(nil, hdr)
	b.StartQuestions()
	b.Question(qs[0])
	b.StartAnswers()
	b.AResource(dnsmessage.ResourceHeader{Name: qs[0].Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: ip})
	out, _ := b.Finish()
	return out
}

// fakeSocks: a SOCKS5 server that answers DNS over TCP itself (as if 1.1.1.1:53 through the tunnel) and
// counts what it was asked to connect to.
func fakeSocks(t *testing.T, ip [4]byte, targets *atomic.Value) string {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b := make([]byte, 262)
				io.ReadFull(c, b[:3])
				c.Write([]byte{5, 0})
				io.ReadFull(c, b[:4])
				var host string
				switch b[3] {
				case 1:
					io.ReadFull(c, b[:4])
					host = netip.AddrFrom4([4]byte(b[:4])).String()
				case 3:
					io.ReadFull(c, b[:1])
					n := int(b[0])
					io.ReadFull(c, b[:n])
					host = string(b[:n])
				}
				io.ReadFull(c, b[:2])
				port := binary.BigEndian.Uint16(b[:2])
				targets.Store(net.JoinHostPort(host, itoa(port)))
				c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				if port == 53 {
					var l [2]byte
					io.ReadFull(c, l[:])
					q := make([]byte, binary.BigEndian.Uint16(l[:]))
					io.ReadFull(c, q)
					a := answer(q, ip)
					c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
					return
				}
				io.Copy(c, c) // echo
			}(c)
		}
	}()
	return ln.Addr().String()
}

func itoa(p uint16) string { return strconv.Itoa(int(p)) }

// fakeUDPDNS: the "Russian resolver", reached directly.
func fakeUDPDNS(t *testing.T, ip [4]byte, hits *atomic.Int32) string {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			hits.Add(1)
			pc.WriteTo(answer(b[:n], ip), addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestDNS(t *testing.T) {
	var targets atomic.Value
	var direct atomic.Int32
	h := New(Config{Socks: fakeSocks(t, [4]byte{93, 184, 215, 14}, &targets), RUDomains: []string{"ru", "xn--p1ai"}, ViaVPN: func(n string) bool { return strings.HasSuffix(n, "example-spb.ru") },
		DirectDNS: fakeUDPDNS(t, [4]byte{77, 88, 55, 88}, &direct)})

	// foreign name: over TCP through the tunnel; the ip is remembered with its name
	a := h.Resolve(query("example.com.", dnsmessage.TypeA))
	if a == nil || targets.Load() != "1.1.1.1:53" {
		t.Fatalf("foreign query: %v via %v", a, targets.Load())
	}
	if h.names[netip.AddrFrom4([4]byte{93, 184, 215, 14})] != "example.com" {
		t.Fatal("name not remembered for the exit")
	}
	// the profile's resolver, read on every query; "" keeps the built-in one
	srv := ""
	h.cfg.DNSFrom = func() string { return srv }
	if h.Resolve(query("example.net.", dnsmessage.TypeA)); targets.Load() != "1.1.1.1:53" {
		t.Fatalf("empty DNSFrom: via %v", targets.Load())
	}
	srv = "203.0.113.5:53"
	if a := h.Resolve(query("example.org.", dnsmessage.TypeA)); a == nil || targets.Load() != "203.0.113.5:53" {
		t.Fatalf("profile DNS: %v via %v", a, targets.Load())
	}
	h.cfg.DNSFrom = nil
	// the profile's Russian zones and direct resolver
	h.cfg.RUFrom = func() []string { return []string{"by"} }
	if h.isRU("ya.ru") || !h.isRU("tut.by") {
		t.Fatal("RUFrom not used")
	}
	h.cfg.RUFrom = nil
	// Russian name: directly; its address is then reached directly
	if a := h.Resolve(query("ya.ru.", dnsmessage.TypeA)); a == nil || direct.Load() != 1 {
		t.Fatal("Russian name not asked directly")
	}
	if !h.direct[netip.AddrFrom4([4]byte{77, 88, 55, 88})] {
		t.Fatal("Russian address not marked direct")
	}
	if !h.isRU("пример.xn--p1ai.") || h.isRU("ru.example.com") || h.isRU("notru") ||
		h.isRU("www.example-spb.ru.") || !h.isRU("other-spb.ru") {
		t.Fatal("isRU")
	}
	// IPv6 and HTTPS records: empty answers, nothing asked
	before := direct.Load()
	for _, ty := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeHTTPS} {
		r := h.Resolve(query("ya.ru.", ty))
		var p dnsmessage.Parser
		hdr, err := p.Start(r)
		p.SkipAllQuestions()
		rs, _ := p.AllAnswers()
		if err != nil || hdr.RCode != dnsmessage.RCodeSuccess || len(rs) != 0 || hdr.ID != 77 {
			t.Fatalf("%v: %+v %v", ty, hdr, rs)
		}
	}
	if direct.Load() != before {
		t.Fatal("AAAA was forwarded")
	}
	if h.Resolve([]byte("junk")) != nil {
		t.Fatal("junk answered")
	}
}

func TestDNSFailureIsServfail(t *testing.T) {
	h := New(Config{Socks: "127.0.0.1:1"}) // nothing listens
	r := h.Resolve(query("example.com.", dnsmessage.TypeA))
	var p dnsmessage.Parser
	hdr, err := p.Start(r)
	if err != nil || hdr.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("want SERVFAIL, got %+v %v", hdr, err)
	}
}

func TestSocksConnectByName(t *testing.T) {
	var targets atomic.Value
	addr := fakeSocks(t, [4]byte{1, 2, 3, 4}, &targets)
	c, err := socksConnect(context.Background(), addr, "example.com", 443)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if targets.Load() != "example.com:443" {
		t.Fatalf("asked for %v", targets.Load())
	}
	c.Write([]byte("ping"))
	b := make([]byte, 4)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "ping" {
		t.Fatalf("relay: %q %v", b, err)
	}
}

// fakeTCP: an adapter.TCPConn over a pipe with a chosen destination.
type fakeTCP struct {
	net.Conn
	dst netip.Addr
}

func (f fakeTCP) ID() stack.TransportEndpointID {
	return stack.TransportEndpointID{LocalAddress: tcpip.AddrFromSlice(f.dst.AsSlice()), LocalPort: 80}
}

// The stack calls the handler on its own goroutine: a long connection must not hold up the next one
// (this blocked the phone after the first long-lived connection).
func TestHandleTCPReturnsAtOnce(t *testing.T) {
	var targets atomic.Value
	h := New(Config{Socks: fakeSocks(t, [4]byte{1, 2, 3, 4}, &targets)})
	a, b := net.Pipe()
	defer b.Close()
	done := make(chan struct{})
	go func() { h.HandleTCP(fakeTCP{a, netip.MustParseAddr("8.8.8.8")}); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("HandleTCP blocks for the life of the connection")
	}
	b.Write([]byte("hi"))
	buf := make([]byte, 2)
	b.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(b, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("not relayed through the proxy: %q %v", buf, err)
	}
	if targets.Load() != "8.8.8.8:80" {
		t.Fatalf("asked for %v", targets.Load())
	}
	// the screen's traffic: 2 bytes went up, the echo brought 2 back (counted right after the write returns)
	for i := 0; i < 100 && h.Down.Load() < 2; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if up, down := h.Up.Load(), h.Down.Load(); up != 2 || down != 2 {
		t.Fatalf("traffic up=%d down=%d, want 2/2", up, down)
	}
}

func TestOwnSubnetRefused(t *testing.T) {
	var targets atomic.Value
	h := New(Config{Socks: fakeSocks(t, [4]byte{1, 2, 3, 4}, &targets)})
	a, b := net.Pipe()
	h.HandleTCP(fakeTCP{a, netip.MustParseAddr("172.19.0.2")})
	b.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := b.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection to our own resolver address not closed")
	}
	if targets.Load() != nil {
		t.Fatal("went to the proxy")
	}
}
