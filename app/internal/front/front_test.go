package front

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"tunnelapp/internal/selector"
)

// ---- fake core: a SOCKS5 server whose "upstream" is scripted

type fakeCore struct {
	mode    string // ok, dead, freeze, echo, slow, mute
	delay   time.Duration
	ln      net.Listener
	accepts atomic.Int32
	mu      sync.Mutex
	targets []string // SOCKS targets requested
	got     [][]byte // first bytes received after CONNECT
}

func startCore(t *testing.T, mode string, delay time.Duration) *fakeCore {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fc := &fakeCore{mode: mode, delay: delay, ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			fc.accepts.Add(1)
			go fc.serve(c)
		}
	}()
	return fc
}

func (fc *fakeCore) port() int { return fc.ln.Addr().(*net.TCPAddr).Port }

func record(n int) []byte {
	r := make([]byte, 5+n)
	r[0], r[1], r[2] = 0x17, 3, 3
	binary.BigEndian.PutUint16(r[3:5], uint16(n))
	return r
}

func (fc *fakeCore) serve(c net.Conn) {
	defer c.Close()
	if fc.mode == "dead" {
		return
	}
	br := bufio.NewReader(c)
	if fc.mode == "mute" { // takes the connection and never says a word
		io.Copy(io.Discard, br)
		return
	}
	h := make([]byte, 3)
	if _, err := io.ReadFull(br, h); err != nil {
		return
	}
	c.Write([]byte{5, 0})
	r := make([]byte, 4)
	io.ReadFull(br, r)
	var host string
	switch r[3] {
	case 1:
		a := make([]byte, 4)
		io.ReadFull(br, a)
		host = net.IP(a).String()
	case 4:
		a := make([]byte, 16)
		io.ReadFull(br, a)
		host = net.IP(a).String()
	case 3:
		l, _ := br.ReadByte()
		a := make([]byte, l)
		io.ReadFull(br, a)
		host = string(a)
	}
	pb := make([]byte, 2)
	io.ReadFull(br, pb)
	fc.mu.Lock()
	fc.targets = append(fc.targets, net.JoinHostPort(host, fmt.Sprint(binary.BigEndian.Uint16(pb))))
	fc.mu.Unlock()
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 65536)
	n, _ := br.Read(buf)
	c.SetReadDeadline(time.Time{})
	fc.mu.Lock()
	fc.got = append(fc.got, append([]byte(nil), buf[:n]...))
	fc.mu.Unlock()
	time.Sleep(fc.delay)
	switch fc.mode {
	case "ok", "slow":
		for i := 0; i < 20; i++ {
			if _, err := c.Write(record(1000)); err != nil {
				return
			}
		}
	case "freeze":
		c.Write(record(1000))
		r := record(1000)
		c.Write(r[:500]) // half a record, then silence: what a TSPU freeze looks like
		time.Sleep(10 * time.Second)
	case "echo":
		c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	}
}

// ---- harness

type harness struct {
	f      *Front
	sel    *selector.Selector
	addr   string
	events chan Event
}

func newHarness(t *testing.T, cores map[string]*fakeCore, tune func(*selector.Policy)) *harness {
	var vs []*selector.Variant
	for id, fc := range cores {
		vs = append(vs, &selector.Variant{ID: id, Tags: []string{"ru-entry"}, Port: fc.port(), Core: "fake"})
	}
	p := selector.DefaultPolicy()
	p.FirstReply = time.Second
	p.Stall = 700 * time.Millisecond
	p.Stagger = 30 * time.Millisecond
	if tune != nil {
		tune(&p)
	}
	sel := selector.New(vs, p, filepath.Join(t.TempDir(), "state.json"))
	h := &harness{sel: sel, events: make(chan Event, 1000)}
	h.f = &Front{Sel: sel, NetID: func() string { return "net" }, Log: func(string) {},
		Emit: func(e Event) {
			select {
			case h.events <- e:
			default:
			}
		}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go h.f.Serve(ln)
	h.addr = ln.Addr().String()
	return h
}

var clientHello = []byte{0x16, 3, 1, 0, 5, 1, 2, 3, 4, 5}

// socks opens a SOCKS5 CONNECT to host:port through the front, sends first, returns the conn.
func (h *harness) socks(t *testing.T, host string, port int, first []byte) net.Conn {
	c, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte{5, 1, 0})
	io.ReadFull(c, make([]byte, 2))
	c.Write(append([]byte{5, 1, 0}, socksAddr(host, port)...))
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0 {
		t.Fatalf("socks reply %v %v", rep, err)
	}
	c.Write(first)
	return c
}

func readAll(c net.Conn, max time.Duration) (int, time.Duration) {
	c.SetReadDeadline(time.Now().Add(max))
	t0 := time.Now()
	n, _ := io.Copy(io.Discard, c)
	return int(n), time.Since(t0)
}

const full = 20 * 1005

// ---- tests

func TestRaceFastestWinsLosersNotPenalised(t *testing.T) {
	fast := startCore(t, "ok", 0)
	slow := startCore(t, "slow", 300*time.Millisecond)
	h := newHarness(t, map[string]*fakeCore{"fast": fast, "slow": slow}, nil)
	for i := 0; i < 10; i++ {
		c := h.socks(t, "example.com", 443, clientHello)
		if n, _ := readAll(c, 5*time.Second); n != full {
			t.Fatalf("conn %d got %d bytes", i, n)
		}
		c.Close()
	}
	sn := h.sel.Snapshot("net")
	for _, r := range sn.Variants {
		if r.ID == "slow" && r.Losses != 0 {
			t.Fatalf("slow path penalised for losing races: %+v", r)
		}
		if r.ID == "fast" && r.Wins < 8 {
			t.Fatalf("fast path won only %d", r.Wins)
		}
	}
	if fast.targets[0] != "example.com:443" {
		t.Fatalf("target sent to core: %v", fast.targets)
	}
	if !bytes.Equal(fast.got[0], clientHello) {
		t.Fatalf("first flight not replayed: %v", fast.got[0])
	}
}

func TestDeadPathsFallThrough(t *testing.T) {
	d1 := startCore(t, "dead", 0)
	d2 := startCore(t, "dead", 0)
	ok := startCore(t, "ok", 0)
	h := newHarness(t, map[string]*fakeCore{"d1": d1, "d2": d2, "ok": ok}, func(p *selector.Policy) { p.RaceK = 1 })
	for i := 0; i < 3; i++ { // the live path starts in the cooling tier, so the dead ones are tried first
		h.sel.Failure("net", "ok", 1)
	}
	for i := 0; i < 6; i++ {
		c := h.socks(t, "example.com", 443, clientHello)
		if n, _ := readAll(c, 5*time.Second); n != full {
			t.Fatalf("conn %d: %d bytes", i, n)
		}
		c.Close()
	}
	tried := map[string]int32{"d1": d1.accepts.Load(), "d2": d2.accepts.Load()}
	for _, r := range h.sel.Snapshot("net").Variants {
		if tried[r.ID] > 0 && r.Losses == 0 {
			t.Fatalf("dead path tried %d times but no failure recorded: %+v", tried[r.ID], r)
		}
	}
	if tried["d1"]+tried["d2"] == 0 {
		t.Fatal("dead paths never tried; the test proves nothing")
	}
}

func TestAllDeadClosesClient(t *testing.T) {
	d := startCore(t, "dead", 0)
	h := newHarness(t, map[string]*fakeCore{"d": d}, nil)
	c := h.socks(t, "example.com", 443, clientHello)
	n, el := readAll(c, 10*time.Second)
	if n != 0 || el > 5*time.Second {
		t.Fatalf("got %d bytes after %v", n, el)
	}
	if h.f.Failed.Load() != 1 {
		t.Fatal("failed connection not counted")
	}
}

func TestFreezeWatchdog(t *testing.T) {
	fz := startCore(t, "freeze", 0)
	h := newHarness(t, map[string]*fakeCore{"fz": fz}, nil)
	c := h.socks(t, "example.com", 443, clientHello)
	n, el := readAll(c, 8*time.Second)
	if n != 1005+500 {
		t.Fatalf("got %d bytes", n)
	}
	if el > 2500*time.Millisecond {
		t.Fatalf("frozen flow closed after %v (stall 700 ms)", el)
	}
	if h.f.Freezes.Load() != 1 {
		t.Fatal("freeze not counted")
	}
	sn := h.sel.Snapshot("net")
	if len(sn.Freezes) != 1 || sn.Freezes[0].Bytes != 1505 || sn.Freezes[0].Records != 2 {
		t.Fatalf("freeze record: %+v", sn.Freezes)
	}
}

func TestQuietBetweenRecordsIsNotAFreeze(t *testing.T) {
	// a whole record then silence (an idle connection) must stay open
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	fc := &fakeCore{ln: ln}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 512)
		c.Read(buf)
		c.Write([]byte{5, 0})
		c.Read(buf)
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		c.Read(buf)
		c.Write(record(100))
		time.Sleep(3 * time.Second)
		c.Write(record(100))
	}()
	h := newHarness(t, map[string]*fakeCore{"idle": fc}, nil)
	c := h.socks(t, "example.com", 443, clientHello)
	n, _ := readAll(c, 5*time.Second)
	if n != 210 || h.f.Freezes.Load() != 0 {
		t.Fatalf("idle connection: %d bytes, %d freezes", n, h.f.Freezes.Load())
	}
}

func TestNonReplayableUsesOnePath(t *testing.T) {
	a := startCore(t, "echo", 0)
	b := startCore(t, "echo", 0)
	cc := startCore(t, "echo", 0)
	h := newHarness(t, map[string]*fakeCore{"a": a, "b": b, "c": cc}, nil)
	c := h.socks(t, "example.com", 80, []byte("POST /pay HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	readAll(c, 3*time.Second)
	if tot := a.accepts.Load() + b.accepts.Load() + cc.accepts.Load(); tot != 1 {
		t.Fatalf("a POST was sent over %d paths", tot)
	}
}

func TestHTTPConnect(t *testing.T) {
	ok := startCore(t, "ok", 0)
	h := newHarness(t, map[string]*fakeCore{"ok": ok}, nil)
	c, _ := net.Dial("tcp", h.addr)
	defer c.Close()
	fmt.Fprintf(c, "CONNECT example.org:8443 HTTP/1.1\r\nHost: example.org:8443\r\nProxy-Authorization: x\r\n\r\n")
	br := bufio.NewReader(c)
	line, _ := br.ReadString('\n')
	if !strings.Contains(line, "200") {
		t.Fatalf("reply %q", line)
	}
	br.ReadString('\n')
	c.Write(clientHello)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _ := io.Copy(io.Discard, br)
	if n != full || ok.targets[0] != "example.org:8443" {
		t.Fatalf("%d bytes, targets %v", n, ok.targets)
	}
}

func TestPlainHTTPRewritten(t *testing.T) {
	e := startCore(t, "echo", 0)
	h := newHarness(t, map[string]*fakeCore{"e": e}, nil)
	c, _ := net.Dial("tcp", h.addr)
	defer c.Close()
	fmt.Fprintf(c, "GET http://example.com/a?b=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\n"+
		"Connection: keep-alive\r\nUser-Agent: t\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, _ := io.ReadAll(c)
	if !strings.HasSuffix(string(resp), "ok") {
		t.Fatalf("response %q", resp)
	}
	got := string(e.got[0])
	want := "GET /a?b=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: t\r\nConnection: close\r\n\r\n"
	if got != want || e.targets[0] != "example.com:80" {
		t.Fatalf("upstream got %q to %v", got, e.targets)
	}
}

func TestHTTPProxyRefusals(t *testing.T) {
	e := startCore(t, "echo", 0)
	h := newHarness(t, map[string]*fakeCore{"e": e}, nil)
	ask := func(req string) string {
		c, _ := net.Dial("tcp", h.addr)
		defer c.Close()
		io.WriteString(c, req)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		line, _ := bufio.NewReader(c).ReadString('\n')
		return line
	}
	cases := map[string]string{
		"GET / HTTP/1.1\r\nHost: 127.0.0.1:1080\r\n\r\n":                      "400", // a web page hitting the port
		"CONNECT example.com:0 HTTP/1.1\r\n\r\n":                              "400",
		"CONNECT " + strings.Repeat("a", 300) + ":443 HTTP/1.1\r\n\r\n":       "400",
		"CONNECT example.com HTTP/1.1\r\n\r\n":                                "400",
		"CONNECT x:443 HTTP/1.1\r\nX: " + strings.Repeat("a", 40000) + "\r\n": "431",
	}
	for req, want := range cases {
		if got := ask(req); !strings.Contains(got, want) {
			t.Errorf("%.40q: got %q, want %s", req, got, want)
		}
	}
	if e.accepts.Load() != 0 {
		t.Fatalf("refused requests reached a core %d times", e.accepts.Load())
	}
}

func TestSocksOnlyConnect(t *testing.T) {
	e := startCore(t, "echo", 0)
	h := newHarness(t, map[string]*fakeCore{"e": e}, nil)
	c, _ := net.Dial("tcp", h.addr)
	defer c.Close()
	c.Write([]byte{5, 1, 0})
	io.ReadFull(c, make([]byte, 2))
	c.Write(append([]byte{5, 3, 0}, socksAddr("1.2.3.4", 53)...)) // UDP ASSOCIATE
	rep := make([]byte, 10)
	io.ReadFull(c, rep)
	if rep[1] != 7 {
		t.Fatalf("UDP associate reply %d, want 7 (not supported)", rep[1])
	}
}

func TestTLSRecords(t *testing.T) {
	r := &tlsRecords{isTLS: -1}
	stream := append(record(10), record(3)...)
	for i := range stream { // byte by byte: headers split across reads
		r.feed(stream[i : i+1])
		if i == 2 && !r.midRecord() {
			t.Fatal("partial header not mid-record")
		}
	}
	if r.records != 2 || r.midRecord() {
		t.Fatalf("records %d mid %v", r.records, r.midRecord())
	}
	r.feed(record(100)[:50])
	if !r.midRecord() {
		t.Fatal("half record not mid-record")
	}
	p := &tlsRecords{isTLS: -1}
	p.feed([]byte("HTTP/1.1 200 OK\r\n"))
	if p.isTLS != 0 || p.midRecord() {
		t.Fatal("plaintext treated as TLS")
	}
}

func TestSocksAddrAndReplayable(t *testing.T) {
	if b := socksAddr("1.2.3.4", 443); !bytes.Equal(b, []byte{1, 1, 2, 3, 4, 1, 187}) {
		t.Fatalf("v4 %v", b)
	}
	if b := socksAddr("::1", 80); b[0] != 4 || len(b) != 19 {
		t.Fatalf("v6 %v", b)
	}
	if b := socksAddr("ya.ru", 80); b[0] != 3 || b[1] != 5 || string(b[2:7]) != "ya.ru" {
		t.Fatalf("name %v", b)
	}
	for first, want := range map[string]bool{"": true, "\x16\x03\x01": true, "GET / HTTP/1.1": true,
		"POST / HTTP/1.1": false, "SSH-2.0-x": false} {
		if replayable([]byte(first)) != want {
			t.Errorf("replayable(%q) != %v", first, want)
		}
	}
}

func TestLocalTargetsRefused(t *testing.T) {
	e := startCore(t, "echo", 0)
	h := newHarness(t, map[string]*fakeCore{"e": e}, nil)
	for _, host := range []string{"127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.169.254", "::1", "localhost", "0.0.0.0"} {
		c, _ := net.Dial("tcp", h.addr)
		c.Write([]byte{5, 1, 0})
		io.ReadFull(c, make([]byte, 2))
		c.Write(append([]byte{5, 1, 0}, socksAddr(host, 80)...))
		rep := make([]byte, 10)
		io.ReadFull(c, rep)
		c.Close()
		if rep[1] != 2 {
			t.Errorf("SOCKS to %s: reply %d, want 2", host, rep[1])
		}
		c, _ = net.Dial("tcp", h.addr)
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\n\r\n", net.JoinHostPort(host, "80"))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, _ := bufio.NewReader(c).ReadString('\n')
		c.Close()
		if !strings.Contains(line, "403") {
			t.Errorf("CONNECT to %s: %q", host, line)
		}
	}
	if e.accepts.Load() != 0 {
		t.Fatal("a local target reached a core")
	}
	if !localTarget("[fe80::1]") || localTarget("8.8.8.8") || localTarget("ya.ru") {
		t.Fatal("localTarget classification")
	}
}

// A frozen flow ends with a reset (the app sees an error, not a short reply); two freezes on one path within the
// burst window put it aside, so the next flow goes another way at once.
func TestFreezeResetAndBurst(t *testing.T) {
	fz, ok := startCore(t, "freeze", 0), startCore(t, "ok", 0)
	h := newHarness(t, map[string]*fakeCore{"fz": fz, "ok": ok}, func(p *selector.Policy) { p.RaceK = 1 })
	// make the freezing path the favourite
	for i := 0; i < 30; i++ {
		h.sel.Success("net", "fz", 10*time.Millisecond)
	}
	// flows until two have frozen (the sampler may send one to the good path in between)
	resets, freezes, burst := 0, 0, false
	for i := 0; i < 10 && freezes < 2; i++ {
		c := h.socks(t, "example.com", 443, clientHello)
		buf := make([]byte, 65536)
		c.SetReadDeadline(time.Now().Add(8 * time.Second))
		for {
			_, err := c.Read(buf)
			if err != nil {
				if errors.Is(err, syscall.ECONNRESET) {
					resets++
				}
				break
			}
		}
		c.Close()
		time.Sleep(50 * time.Millisecond)
		for len(h.events) > 0 {
			if e := <-h.events; e["ev"] == "freeze" {
				freezes++
				burst = burst || e["burst"] == true
			}
		}
	}
	if freezes != 2 || resets != freezes {
		t.Fatalf("freezes %d, ended with a reset %d", freezes, resets)
	}
	if !burst {
		t.Fatal("two freezes in a row not seen as a burst")
	}
	for i := 0; i < 20; i++ {
		if w := h.sel.Wave("net", 1, nil); len(w) != 1 || w[0] != "ok" {
			t.Fatalf("after the burst the frozen path is still first: %v", w)
		}
	}
}

func TestDirectHostsSkipThePaths(t *testing.T) {
	ok := startCore(t, "ok", 0)
	h := newHarness(t, map[string]*fakeCore{"ok": ok}, nil)
	h.f.Direct = func(host string) bool { return strings.HasSuffix(host, ".ru") }
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	var dialed []string
	old := dialDirect
	dialDirect = func(addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return net.Dial("tcp", echo.Addr().String())
	}
	defer func() { dialDirect = old }()

	c := h.socks(t, "ya.ru", 443, []byte("hello"))
	buf := make([]byte, 5)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("direct echo %q %v", buf, err)
	}
	c.Close()
	if len(dialed) != 1 || dialed[0] != "ya.ru:443" || len(ok.targets) != 0 {
		t.Fatalf("dialed %v, path targets %v", dialed, ok.targets)
	}
	// anything else still goes through a path
	c = h.socks(t, "example.org", 443, clientHello)
	defer c.Close()
	if n, _ := readAll(c, 5*time.Second); n != full || len(dialed) != 1 {
		t.Fatalf("%d bytes, dialed %v", n, dialed)
	}
}

// A path whose core never answers must not hold back the one that did.
func TestMuteLoserDoesNotDelayWinner(t *testing.T) {
	h := newHarness(t, map[string]*fakeCore{"mute": startCore(t, "mute", 0), "ok": startCore(t, "ok", 50*time.Millisecond)}, nil)
	t0 := time.Now()
	c := h.socks(t, "example.com", 443, clientHello)
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(8 * time.Second))
	if _, err := c.Read(make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("the winner waited %s for the loser", d)
	}
}

// An app that stops reading (a paused film) stops the path in the middle of a record: nobody's fault.
func TestSlowAppIsNotAFreeze(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.ReadFull(c, make([]byte, 3))
		c.Write([]byte{5, 0})
		c.Read(make([]byte, 300))
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		c.Read(make([]byte, 300))
		all := bytes.Repeat(record(16000), 3000) // ~48 MB, more than the buffers on the way hold
		for len(all) > 0 {                       // in pieces that never end where a record does
			n := min(10007, len(all))
			if _, err := c.Write(all[:n]); err != nil {
				return
			}
			all = all[n:]
		}
	}()
	h := newHarness(t, map[string]*fakeCore{"a": {ln: ln}}, nil)
	c := h.socks(t, "example.com", 443, clientHello)
	defer c.Close()
	time.Sleep(2500 * time.Millisecond) // Stall is 0.7 s here
	if n := h.f.Freezes.Load(); n != 0 {
		t.Fatalf("a slow app was taken for a freeze (%d)", n)
	}
	if n, _ := io.Copy(io.Discard, c); n < 3000*16005 {
		t.Fatalf("the rest did not come: %d", n)
	}
}

// The storage path joins as soon as the first wave has failed: with three dead paths tried one at a time it is the
// second one tried, not the fourth, and it is not touched while the usual paths work.
func TestSecondPathJoinsAfterFirstWave(t *testing.T) {
	cores := map[string]*fakeCore{"d1": startCore(t, "dead", 0), "d2": startCore(t, "dead", 0), "d3": startCore(t, "dead", 0)}
	h := newHarness(t, cores, func(p *selector.Policy) { p.RaceK = 1 })
	polka := startCore(t, "ok", 0)
	vs := []*selector.Variant{{ID: "polka", Tags: []string{"reserve"}, Port: polka.port(), Core: "fake", Via: true, Second: true}}
	for id, c := range cores {
		vs = append(vs, &selector.Variant{ID: id, Tags: []string{"ru-entry"}, Port: c.port(), Core: "fake"})
	}
	h.sel.SetVariants(vs)
	c := h.socks(t, "example.com", 443, clientHello)
	if n, _ := readAll(c, 5*time.Second); n != full {
		t.Fatalf("%d bytes", n)
	}
	c.Close()
	dead := 0
	for _, d := range cores {
		dead += int(d.accepts.Load())
	}
	if dead != 1 || polka.accepts.Load() != 1 {
		t.Fatalf("dead paths tried %d times, polka %d", dead, polka.accepts.Load())
	}

	ok := startCore(t, "ok", 0)
	h.sel.SetVariants(append(vs[:1:1], &selector.Variant{ID: "ok", Port: ok.port(), Core: "fake"}))
	for i := 0; i < 5; i++ {
		c := h.socks(t, "example.com", 443, clientHello)
		readAll(c, 5*time.Second)
		c.Close()
	}
	if polka.accepts.Load() != 1 {
		t.Fatal("used although the usual path works")
	}
}
