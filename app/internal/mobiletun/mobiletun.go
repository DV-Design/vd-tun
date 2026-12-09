// Package mobiletun turns the packets of a TUN device (Android VpnService) into connections:
//
//   - TCP goes to our local proxy (SOCKS5), where the controller races paths. The name the app asked DNS for is
//     sent instead of the IP when we know it, so the exit resolves it itself.
//   - DNS (UDP 53) is answered here: Russian names by a Russian resolver directly, everything else over TCP
//     through the tunnel. IPv6 answers are left out (the exits speak IPv4), so apps use IPv4.
//   - Addresses learned for Russian names, and local networks, are reached directly. Direct sockets come from
//     our own app, which the VPN leaves out, so they never loop back into the TUN.
//   - Other UDP (QUIC, calls) is dropped for now: browsers fall back to TCP; nothing leaves outside the tunnel.
package mobiletun

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"github.com/xjasonlyu/tun2socks/v2/core/device/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type Config struct {
	Socks      string                 // our proxy, 127.0.0.1:port
	RUDomains  []string               // suffixes without dot: ru, su, xn--p1ai...
	ViaVPN     func(name string) bool // through the tunnel although under RUDomains (nil: none)
	RemoteDNS  string                 // asked through the tunnel over TCP, e.g. 1.1.1.1:53
	DNSFrom    func() string          // if set and not "": our resolver from the profile, read on every query
	RUFrom     func() []string        // if set: the Russian suffixes in force (profile), instead of RUDomains
	DirectFrom func() string          // if set and not "": the direct resolver in force (profile), instead of DirectDNS
	DirectDNS  string                 // asked directly over UDP for Russian names, e.g. 77.88.8.8:53
	DialDirect func(ctx context.Context, network, addr string) (net.Conn, error)
	Log        func(string)
	Debug      bool // log the first connections and names in detail (never on by default: names are private)
}

// Handler implements adapter.TransportHandler.
type Handler struct {
	cfg Config

	mu     sync.Mutex
	names  map[netip.Addr]string // foreign answers: ip -> name (sent to the exit instead of the ip)
	direct map[netip.Addr]bool   // answers for Russian names: reached directly

	debug atomic.Int32 // first events are logged in detail (diagnostics)

	Stats struct {
		sync.Mutex
		TCP, TCPDirect, DNS, DNSDirect, UDPDropped int64
	}
	// payload bytes carried for the apps (TCP both ways, proxied and direct): the traffic shown on the screen
	Up, Down atomic.Int64
}

func New(cfg Config) *Handler {
	if cfg.RemoteDNS == "" {
		cfg.RemoteDNS = "1.1.1.1:53"
	}
	if cfg.DirectDNS == "" {
		cfg.DirectDNS = "77.88.8.8:53"
	}
	if cfg.DialDirect == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		cfg.DialDirect = d.DialContext
	}
	if cfg.Log == nil {
		cfg.Log = func(string) {}
	}
	return &Handler{cfg: cfg, names: map[netip.Addr]string{}, direct: map[netip.Addr]bool{}}
}

// Stack: a running network stack on a TUN file descriptor.
type Stack struct {
	st  *stack.Stack
	dev interface{ Close() }
}

// Start takes over the TUN device fd (owned by the caller until Close).
func Start(fd int, mtu uint32, h *Handler) (*Stack, error) {
	dev, err := fdbased.Open(strconv.Itoa(fd), mtu, 0)
	if err != nil {
		return nil, err
	}
	st, err := core.CreateStack(&core.Config{LinkEndpoint: dev, TransportHandler: h})
	if err != nil {
		dev.Close()
		return nil, err
	}
	return &Stack{st: st, dev: dev}, nil
}

func (s *Stack) Close() {
	s.st.Close()
	s.dev.Close()
	s.st.Wait()
}

func (h *Handler) dbg(format string, a ...interface{}) {
	if h.cfg.Debug && h.debug.Add(1) <= 200 {
		h.cfg.Log(fmt.Sprintf(format, a...))
	}
}

func (h *Handler) count(f *int64) {
	h.Stats.Lock()
	*f++
	h.Stats.Unlock()
}

func (h *Handler) isRU(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	under := func(list []string) bool {
		for _, d := range list {
			if name == d || strings.HasSuffix(name, "."+d) {
				return true
			}
		}
		return false
	}
	ru := h.cfg.RUDomains
	if h.cfg.RUFrom != nil {
		ru = h.cfg.RUFrom()
	}
	return under(ru) && (h.cfg.ViaVPN == nil || !h.cfg.ViaVPN(name))
}

// tunNet: the VpnService interface subnet (172.19.0.1/30, resolver 172.19.0.2).
var tunNet = netip.MustParsePrefix("172.19.0.0/30")

func local(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified()
}

// ---- TCP

// HandleTCP is called on the stack's own goroutine: it must return at once.
func (h *Handler) HandleTCP(c adapter.TCPConn) { go h.tcp(c) }

func (h *Handler) tcp(c adapter.TCPConn) {
	defer c.Close()
	id := c.ID()
	ip, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	ip = ip.Unmap()
	port := id.LocalPort
	h.dbg("tcp in %s:%d from %v:%d", ip, port, id.RemoteAddress, id.RemotePort)
	if tunNet.Contains(ip) {
		return // our own TUN subnet (e.g. Private DNS probing the resolver address on 853): refuse at once
	}
	h.mu.Lock()
	name, viaDirect := h.names[ip], h.direct[ip]
	h.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	var up net.Conn
	var err error
	if viaDirect || local(ip) {
		h.count(&h.Stats.TCPDirect)
		up, err = h.cfg.DialDirect(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(int(port))))
	} else {
		h.count(&h.Stats.TCP)
		host := ip.String()
		if name != "" {
			host = name
		}
		up, err = socksConnect(ctx, h.cfg.Socks, host, port)
	}
	cancel()
	if err != nil {
		h.dbg("tcp %s:%d (%s) direct=%v: %v", ip, port, name, viaDirect || local(ip), err)
		return
	}
	defer up.Close()
	h.dbg("tcp %s:%d (%s) direct=%v: connected", ip, port, name, viaDirect || local(ip))
	pipe(c, up, &h.Down, &h.Up)
}

// counter adds what passes through a copy to n.
type counter struct {
	w io.Writer
	n *atomic.Int64
}

func (c counter) Write(p []byte) (int, error) {
	k, err := c.w.Write(p)
	c.n.Add(int64(k))
	return k, err
}

// pipe copies both ways until both directions end; toA / toB count the bytes written to a / b (may be nil).
func pipe(a, b net.Conn, toA, toB *atomic.Int64) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn, n *atomic.Int64) {
		var w io.Writer = dst
		if n != nil {
			w = counter{dst, n}
		}
		io.Copy(w, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.SetReadDeadline(time.Now())
		}
		done <- struct{}{}
	}
	go cp(a, b, toA)
	cp(b, a, toB)
	<-done
}

// socksConnect: SOCKS5 CONNECT without authentication to host:port through our proxy.
func socksConnect(ctx context.Context, proxy, host string, port uint16) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", proxy)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	fail := func(e error) (net.Conn, error) { c.Close(); return nil, e }
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	var r [2]byte
	if _, err := io.ReadFull(c, r[:]); err != nil || r[0] != 5 || r[1] != 0 {
		return fail(errors.New("socks: no auth refused"))
	}
	req := []byte{5, 1, 0}
	if a, err := netip.ParseAddr(host); err == nil && a.Is4() {
		b := a.As4()
		req = append(append(req, 1), b[:]...)
	} else if err == nil {
		b := a.As16()
		req = append(append(req, 4), b[:]...)
	} else {
		if len(host) > 255 {
			return fail(errors.New("socks: name too long"))
		}
		req = append(append(req, 3, byte(len(host))), host...)
	}
	req = binary.BigEndian.AppendUint16(req, port)
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	var hd [4]byte
	if _, err := io.ReadFull(c, hd[:]); err != nil {
		return fail(err)
	}
	if hd[1] != 0 {
		return fail(fmt.Errorf("socks: refused (%d)", hd[1]))
	}
	skip := 0
	switch hd[3] {
	case 1:
		skip = 4 + 2
	case 4:
		skip = 16 + 2
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return fail(err)
		}
		skip = int(l[0]) + 2
	}
	if _, err := io.CopyN(io.Discard, c, int64(skip)); err != nil {
		return fail(err)
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

// ---- UDP: DNS only

// HandleUDP is called on the stack's own goroutine: it must return at once.
func (h *Handler) HandleUDP(c adapter.UDPConn) { go h.udp(c) }

func (h *Handler) udp(c adapter.UDPConn) {
	defer c.Close()
	if c.ID().LocalPort != 53 {
		h.count(&h.Stats.UDPDropped)
		return
	}
	buf := make([]byte, 4096)
	for {
		c.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			if ans := h.Resolve(q); ans != nil {
				if _, err := c.Write(ans); err != nil {
					h.dbg("dns reply write: %v", err)
				}
			}
		}()
	}
}

// Resolve answers one DNS query (wire format); nil if the query is unusable.
func (h *Handler) Resolve(q []byte) []byte {
	var p dnsmessage.Parser
	hdr, err := p.Start(q)
	if err != nil {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 {
		return nil
	}
	name := qs[0].Name.String()
	if qs[0].Type == dnsmessage.TypeAAAA || qs[0].Type == dnsmessage.TypeHTTPS {
		return empty(hdr, qs[0]) // IPv4 only; no HTTPS records (they carry ECH/QUIC hints)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ru := h.isRU(name)
	var ans []byte
	if ru {
		h.count(&h.Stats.DNSDirect)
		direct := h.cfg.DirectDNS
		if h.cfg.DirectFrom != nil {
			if s := h.cfg.DirectFrom(); s != "" {
				direct = s
			}
		}
		ans, err = h.udpQuery(ctx, direct, q)
	} else {
		h.count(&h.Stats.DNS)
		ans, err = h.tcpQuery(ctx, q)
	}
	if err != nil {
		h.cfg.Log("dns: " + err.Error())
		return servfail(hdr, qs[0])
	}
	n := h.learn(ans, strings.TrimSuffix(name, "."), ru)
	h.dbg("dns %s %s ru=%v: %d addresses", name, qs[0].Type, ru, n)
	return ans
}

func (h *Handler) learn(ans []byte, name string, ru bool) int {
	var p dnsmessage.Parser
	if _, err := p.Start(ans); err != nil {
		return -1
	}
	p.SkipAllQuestions()
	rs, err := p.AllAnswers()
	if err != nil {
		return -1
	}
	n := 0
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.names) > 20000 { // a long-running phone: start over rather than grow without end
		h.names, h.direct = map[netip.Addr]string{}, map[netip.Addr]bool{}
	}
	for _, r := range rs {
		if a, ok := r.Body.(*dnsmessage.AResource); ok {
			ip := netip.AddrFrom4(a.A)
			if ru {
				h.direct[ip] = true
				delete(h.names, ip)
			} else if !h.direct[ip] {
				h.names[ip] = name
			}
			n++
		}
	}
	return n
}

func (h *Handler) udpQuery(ctx context.Context, server string, q []byte) ([]byte, error) {
	c, err := h.cfg.DialDirect(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dl, _ := ctx.Deadline()
	c.SetDeadline(dl)
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	b := make([]byte, 4096)
	n, err := c.Read(b)
	if err != nil {
		return nil, err
	}
	return b[:n], nil
}

func (h *Handler) tcpQuery(ctx context.Context, q []byte) ([]byte, error) {
	server := h.cfg.RemoteDNS
	if h.cfg.DNSFrom != nil {
		if s := h.cfg.DNSFrom(); s != "" {
			server = s
		}
	}
	host, ps, _ := net.SplitHostPort(server)
	port, _ := strconv.Atoi(ps)
	c, err := socksConnect(ctx, h.cfg.Socks, host, uint16(port))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dl, _ := ctx.Deadline()
	c.SetDeadline(dl)
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, b); err != nil {
		return nil, err
	}
	return b, nil
}

func reply(hdr dnsmessage.Header, q dnsmessage.Question, rc dnsmessage.RCode) []byte {
	hdr.Response, hdr.RecursionAvailable, hdr.RCode = true, true, rc
	b := dnsmessage.NewBuilder(nil, hdr)
	b.StartQuestions()
	b.Question(q)
	out, _ := b.Finish()
	return out
}

func empty(hdr dnsmessage.Header, q dnsmessage.Question) []byte {
	return reply(hdr, q, dnsmessage.RCodeSuccess)
}

func servfail(hdr dnsmessage.Header, q dnsmessage.Question) []byte {
	return reply(hdr, q, dnsmessage.RCodeServerFailure)
}
