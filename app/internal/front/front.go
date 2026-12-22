// Package front is the local proxy (SOCKS5 and HTTP CONNECT on one port) that decides, per connection,
// which path carries it.
//
//  1. Race: the app's first flight (TLS ClientHello, or nothing for server-first protocols) is sent over the
//     top-k variants of the best tier, staggered; the first variant that gets a reply byte wins, the others are
//     closed. The app's TLS is end to end, so it cannot tell which path won. Non-idempotent plaintext is not raced.
//  2. Watchdog: the downstream is parsed into TLS records. Silence for Stall inside an unfinished record cannot be a
//     normal pause (servers send whole records) - the path froze. The flow is closed at once so the app reconnects
//     (new connection = new race), and the freeze is recorded with the byte count it stopped at.
package front

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tunnelapp/internal/selector"
)

type Event map[string]interface{}

type Front struct {
	Sel   *selector.Selector
	NetID func() string
	Log   func(string)
	Emit  func(Event)
	// Direct, when set and true for the target host, sends the connection straight out, not through a path
	// (system proxy mode: Russian sites; the OS bypass list cannot hold "*.ru except ...").
	Direct func(host string) bool
	// Tries, when set: how many paths this connection may try (most, or one wave); it may wait for the network first.
	Tries   func(most, wave int) int
	Active  atomic.Int64
	Total   atomic.Int64
	Failed  atomic.Int64
	Freezes atomic.Int64
	Down    atomic.Int64 // bytes to the apps and from them, through the paths
	Up      atomic.Int64
}

func (f *Front) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		go f.handle(c)
	}
}

var dialDirect = func(addr string) (net.Conn, error) { return net.DialTimeout("tcp", addr, 10*time.Second) }

// direct: a plain TCP connection to the target from this computer, bytes copied both ways.
func (f *Front) direct(c net.Conn, br *bufio.Reader, t *target, early []byte) {
	up, err := dialDirect(net.JoinHostPort(t.host, strconv.Itoa(t.port)))
	if err != nil {
		f.Failed.Add(1)
		return
	}
	defer up.Close()
	if len(early) > 0 {
		if _, err := up.Write(early); err != nil {
			return
		}
	}
	go func() {
		io.Copy(up, br)
		if tc, ok := up.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()
	io.Copy(c, up)
}

// ---- local protocol: SOCKS5 or HTTP CONNECT, detected by the first byte

type target struct {
	req  []byte // SOCKS5 ATYP+ADDR+PORT, reused for the upstream request to the core
	host string
	port int
}

// localTarget: loopback, private, link-local and unspecified addresses (and "localhost") never go into the
// tunnel: they mean this computer or its own network, and through the tunnel they would reach the server's.
func localTarget(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast())
}

func (f *Front) handle(c net.Conn) {
	f.Active.Add(1)
	f.Total.Add(1)
	defer f.Active.Add(-1)
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(c)
	b, err := br.Peek(1)
	if err != nil {
		return
	}
	var t *target
	var early []byte
	if b[0] == 5 {
		t, err = socksHandshake(br, c)
	} else {
		t, early, err = httpConnect(br, c)
	}
	if err != nil || t == nil {
		return
	}
	c.SetDeadline(time.Time{})
	if f.Direct != nil && f.Direct(t.host) {
		f.direct(c, br, t, early)
		return
	}
	// First flight: whatever the app sends right after the tunnel opens (TLS ClientHello).
	first := early
	if len(first) == 0 {
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 65536)
		n, rerr := br.Read(buf)
		c.SetReadDeadline(time.Time{})
		first = buf[:n]
		if n == 0 && rerr != nil && !isTimeout(rerr) {
			return
		}
	}
	// Anything still buffered in br belongs to the app stream.
	rest, _ := br.Peek(br.Buffered())
	app := io.MultiReader(bytes.NewReader(append([]byte(nil), rest...)), c)
	br.Discard(len(rest))
	f.relay(c, app, t, first)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func socksHandshake(br *bufio.Reader, c net.Conn) (*target, error) {
	h := make([]byte, 2)
	if _, err := io.ReadFull(br, h); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(br, make([]byte, h[1])); err != nil {
		return nil, err
	}
	c.Write([]byte{5, 0})
	r := make([]byte, 4)
	if _, err := io.ReadFull(br, r); err != nil {
		return nil, err
	}
	var addr []byte
	switch r[3] {
	case 1:
		addr = make([]byte, 4)
	case 4:
		addr = make([]byte, 16)
	case 3:
		l, err := br.ReadByte()
		if err != nil {
			return nil, err
		}
		addr = append([]byte{l}, make([]byte, l)...)
		if _, err := io.ReadFull(br, addr[1:]); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("atyp")
	}
	if r[3] != 3 {
		if _, err := io.ReadFull(br, addr); err != nil {
			return nil, err
		}
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return nil, err
	}
	if r[1] != 1 { // only CONNECT
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return nil, nil
	}
	var host string
	if r[3] == 3 {
		host = string(addr[1:])
	} else {
		host = net.IP(addr).String()
	}
	if localTarget(host) {
		c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}) // connection not allowed by ruleset
		return nil, nil
	}
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	req := append([]byte{r[3]}, addr...)
	req = append(req, pb...)
	return &target{req: req, host: host, port: int(binary.BigEndian.Uint16(pb))}, nil
}

// httpConnect handles "CONNECT host:port" (system proxies on Windows/macOS use it) and plain "GET http://..."
// (forwarded as-is to port 80, so plain-HTTP sites work through the system proxy too).
const maxHeader = 32 << 10 // request line + headers

// readLine reads one line, refusing lines that would push the header past maxHeader.
func readLine(br *bufio.Reader, budget *int) (string, error) {
	var b []byte
	for {
		chunk, err := br.ReadSlice('\n')
		*budget -= len(chunk)
		if *budget < 0 {
			return "", errors.New("header too large")
		}
		b = append(b, chunk...)
		if err == bufio.ErrBufferFull {
			continue
		}
		return string(b), err
	}
}

func httpConnect(br *bufio.Reader, c net.Conn) (*target, []byte, error) {
	budget := maxHeader
	line, err := readLine(br, &budget)
	if err != nil {
		if err.Error() == "header too large" {
			c.Write([]byte("HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n"))
		}
		return nil, nil, err
	}
	parts := strings.Fields(line)
	if len(parts) < 3 {
		return nil, nil, errors.New("bad request")
	}
	var hdr bytes.Buffer
	for {
		l, err := readLine(br, &budget)
		if err != nil {
			if err.Error() == "header too large" {
				c.Write([]byte("HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n"))
			}
			return nil, nil, err
		}
		if l == "\r\n" || l == "\n" {
			break
		}
		// hop-by-hop headers are ours to drop; one request per connection (the next one may be for another host)
		ll := strings.ToLower(l)
		if !strings.HasPrefix(ll, "proxy-") && !strings.HasPrefix(ll, "connection:") && !strings.HasPrefix(ll, "keep-alive:") {
			hdr.WriteString(l)
		}
	}
	method, uri := parts[0], parts[1]
	var hostport string
	var early []byte
	if method == "CONNECT" {
		hostport = uri
	} else {
		if !strings.HasPrefix(uri, "http://") {
			c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			return nil, nil, nil
		}
		rest := strings.TrimPrefix(uri, "http://")
		path := "/"
		if i := strings.IndexAny(rest, "/?"); i >= 0 {
			hostport, path = rest[:i], rest[i:]
			if path[0] == '?' {
				path = "/" + path
			}
		} else {
			hostport = rest
		}
		if _, _, err := net.SplitHostPort(hostport); err != nil {
			hostport = net.JoinHostPort(strings.Trim(hostport, "[]"), "80")
		}
		early = []byte(fmt.Sprintf("%s %s %s\r\n%sConnection: close\r\n\r\n", method, path, parts[2], hdr.String()))
	}
	host, ps, err := net.SplitHostPort(hostport)
	port, perr := strconv.Atoi(ps)
	if err != nil || perr != nil || host == "" || len(host) > 255 || port < 1 || port > 65535 {
		c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return nil, nil, errors.New("bad target")
	}
	if localTarget(host) {
		c.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
		return nil, nil, errors.New("local target")
	}
	if method == "CONNECT" {
		c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	}
	return &target{req: socksAddr(host, port), host: host, port: port}, early, nil
}

func socksAddr(host string, port int) []byte {
	var b []byte
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		b = append([]byte{1}, ip.To4()...)
	} else if ip != nil {
		b = append([]byte{4}, ip.To16()...)
	} else {
		b = append([]byte{3, byte(len(host))}, host...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(port))
}

// ---- upstream: SOCKS5 CONNECT through a core's per-variant inbound

func socksConnect(ctx context.Context, port int, req []byte) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	// a core may answer only when its far end does: whoever has lost the race must not keep the winner waiting
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	fail := func(e error) (net.Conn, error) { c.Close(); return nil, e }
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	h := make([]byte, 2)
	if _, err := io.ReadFull(c, h); err != nil || h[1] != 0 {
		return fail(errors.New("socks auth"))
	}
	if _, err := c.Write(append([]byte{5, 1, 0}, req...)); err != nil {
		return fail(err)
	}
	r := make([]byte, 4)
	if _, err := io.ReadFull(c, r); err != nil {
		return fail(err)
	}
	if r[1] != 0 {
		return fail(fmt.Errorf("socks reply %d", r[1]))
	}
	n := map[byte]int{1: 4, 4: 16}[r[3]]
	if r[3] == 3 {
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return fail(err)
		}
		n = int(l[0])
	}
	if _, err := io.ReadFull(c, make([]byte, n+2)); err != nil {
		return fail(err)
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

// Dial connects to host:port through the path behind a local SOCKS port.
func Dial(ctx context.Context, socks int, host string, port int) (net.Conn, error) {
	return socksConnect(ctx, socks, socksAddr(host, port))
}

// ---- racing

func replayable(first []byte) bool {
	if len(first) == 0 || first[0] == 0x16 {
		return true
	}
	for _, m := range []string{"GET ", "HEAD ", "OPTIONS "} {
		if bytes.HasPrefix(first, []byte(m)) {
			return true
		}
	}
	return false
}

// Lead: how long the usual paths wait for the fast way straight to Italy. It costs this much once when that way has
// just died, and keeps new connections on it otherwise.
var Lead = 900 * time.Millisecond

type win struct {
	vid   string
	conn  net.Conn
	chunk []byte
	lat   time.Duration
}

// racer: one contender. An error after the race was decided is reported as context.Canceled, so a loser that
// was closed by us is not counted as a failure of its path.
func (f *Front) racer(ctx context.Context, vid string, port int, t *target, first []byte, delay, wait time.Duration) (*win, error) {
	w, err := f.contend(ctx, port, t, first, delay, wait)
	if w != nil {
		w.vid = vid
	}
	if err != nil && ctx.Err() != nil {
		return nil, context.Canceled
	}
	return w, err
}

func (f *Front) contend(ctx context.Context, port int, t *target, first []byte, delay, wait time.Duration) (*win, error) {
	select {
	case <-time.After(delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	t0 := time.Now()
	c, err := socksConnect(ctx, port, t.req)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if len(first) > 0 {
		if _, err := c.Write(first); err != nil {
			c.Close()
			return nil, err
		}
	}
	c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 65536)
	n, err := c.Read(buf)
	if n == 0 {
		c.Close()
		if err == nil {
			err = errors.New("empty")
		}
		return nil, err
	}
	c.SetReadDeadline(time.Time{})
	if ctx.Err() != nil { // lost the race after all
		c.Close()
		return nil, ctx.Err()
	}
	return &win{conn: c, chunk: buf[:n], lat: time.Since(t0)}, nil
}

func (f *Front) race(t *target, first []byte) *win {
	nid := f.NetID()
	p := f.Sel.P()
	k := p.RaceK
	if !replayable(first) {
		k = 1
	}
	_, wait := f.Sel.Timing(nid, len(first) > 0 && first[0] == 0x16)
	most := p.MaxAttempts
	if f.Tries != nil {
		most = f.Tries(most, k)
		nid = f.NetID() // it may have waited for another network
	}
	tried := map[string]bool{}
	attempts := 0
	for attempts < most {
		n := k
		if most-attempts < n {
			n = most - attempts
		}
		wave := f.Sel.Wave(nid, n, tried)
		if attempts > 0 { // the best paths gave nothing: the first reserve joins now, not after all the others
			if id := f.Sel.Second(nid, tried); id != "" && !slices.Contains(wave, id) {
				wave = append([]string{id}, wave[:min(len(wave), n-1)]...)
			}
		}
		if len(wave) == 0 {
			return nil
		}
		attempts += len(wave)
		ctx, cancel := context.WithCancel(context.Background())
		type res struct {
			w   *win
			vid string
			err error
		}
		ch := make(chan res, len(wave))
		lead := time.Duration(0)
		if f.Sel.Leads(nid, wave[0]) {
			lead = Lead
		}
		for i, vid := range wave {
			tried[vid] = true
			v := f.Sel.Variant(vid)
			delay := time.Duration(i) * p.Stagger
			if i > 0 && lead > p.Stagger {
				delay += lead - p.Stagger
			}
			go func(i int, vid string, port int) {
				w, err := f.racer(ctx, vid, port, t, first, delay, wait)
				ch <- res{w, vid, err}
			}(i, vid, v.Port)
		}
		var winner *win
		for range wave {
			r := <-ch
			switch {
			case r.err == nil && winner == nil:
				winner = r.w
				cancel()
			case r.err == nil:
				r.w.conn.Close()
			case winner == nil || !errors.Is(r.err, context.Canceled):
				if !errors.Is(r.err, context.Canceled) {
					// the event first: whoever hears it may know that the computer has just woken up
					f.Emit(Event{"ev": "race_fail", "v": r.vid, "port": t.port, "err": short(r.err)})
					f.Sel.Failure(nid, r.vid, 1)
				}
			}
		}
		cancel()
		if winner != nil {
			f.Sel.Success(nid, winner.vid, winner.lat)
			f.Emit(Event{"ev": "race_win", "v": winner.vid, "port": t.port, "lat_ms": winner.lat.Milliseconds(),
				"racers": len(wave), "wave": attempts})
			return winner
		}
	}
	return nil
}

func short(err error) string {
	s := err.Error()
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

// ---- relay with the TLS-record freeze watchdog

type tlsRecords struct {
	isTLS   int    // -1 unknown, 0 no, 1 yes
	pre     []byte // first byte(s) while isTLS is unknown
	hdr     []byte
	rem     int
	records int
}

func (r *tlsRecords) feed(d []byte) {
	if r.isTLS == -1 {
		// the verdict needs two bytes, which may arrive in separate reads
		r.pre = append(r.pre, d...)
		if len(r.pre) < 2 {
			return
		}
		if r.pre[0] >= 0x14 && r.pre[0] <= 0x17 && r.pre[1] == 3 {
			r.isTLS = 1
		} else {
			r.isTLS = 0
		}
		d, r.pre = r.pre, nil
	}
	if r.isTLS != 1 {
		return
	}
	for i := 0; i < len(d); {
		if r.rem > 0 {
			take := min(r.rem, len(d)-i)
			r.rem -= take
			i += take
			continue
		}
		need := 5 - len(r.hdr)
		end := min(i+need, len(d))
		r.hdr = append(r.hdr, d[i:end]...)
		i = end
		if len(r.hdr) == 5 {
			if r.hdr[0] < 0x14 || r.hdr[0] > 0x17 {
				r.isTLS = 0
				return
			}
			r.rem = int(binary.BigEndian.Uint16(r.hdr[3:5]))
			r.hdr = r.hdr[:0]
			r.records++
		}
	}
}

func (r *tlsRecords) midRecord() bool {
	return (r.isTLS == -1 && len(r.pre) > 0 && r.pre[0] >= 0x14 && r.pre[0] <= 0x17) || (r.isTLS == 1 && (r.rem > 0 || (len(r.hdr) > 0 && len(r.hdr) < 5)))
}

// SleepGap: a pause between two half-second ticks longer than this means the computer was asleep.
var SleepGap = 3 * time.Second

func (f *Front) relay(c net.Conn, app io.Reader, t *target, first []byte) {
	w := f.race(t, first)
	if w == nil {
		f.Failed.Add(1)
		f.Emit(Event{"ev": "conn_failed", "port": t.port})
		return
	}
	f.Up.Add(int64(len(first))) // the first flight went with the race
	nid := f.NetID()
	stallAfter, _ := f.Sel.Timing(nid, false)
	up := w.conn
	defer up.Close()
	var mu sync.Mutex
	rec := &tlsRecords{isTLS: -1}
	var down int64
	last := time.Now()
	handing := false // the app has not taken the last piece yet: it is the app that is slow, not the path
	start := time.Now()
	onDown := func(d []byte) {
		mu.Lock()
		rec.feed(d)
		down += int64(len(d))
		last = time.Now()
		mu.Unlock()
		f.Down.Add(int64(len(d)))
	}
	onDown(w.chunk)
	if _, err := c.Write(w.chunk); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { // app -> path
		io.Copy(counted{up, &f.Up}, app)
		if tc, ok := up.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() { // path -> app
		buf := make([]byte, 65536)
		for {
			n, err := up.Read(buf)
			if n > 0 {
				onDown(buf[:n])
				mu.Lock()
				handing = true
				mu.Unlock()
				_, werr := c.Write(buf[:n])
				mu.Lock()
				handing, last = false, time.Now()
				mu.Unlock()
				if werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		// the server finished: tell the app at once (EOF), it may still be sending. In the middle of a TLS record it is
		// the path that ended, not the server: the app must see an error and ask again
		mu.Lock()
		cut := rec.midRecord()
		mu.Unlock()
		if tc, ok := c.(*net.TCPConn); ok {
			if cut {
				tc.SetLinger(0)
				tc.Close()
			}
			tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	lastTick := time.Now()
	for {
		select {
		case <-done:
			// one direction ended; give the other a moment, then close both
			select {
			case <-done:
			case <-time.After(2 * time.Second):
			}
			return
		case <-tick.C:
			mu.Lock()
			if time.Since(lastTick) > SleepGap {
				// the computer slept (or we were not scheduled): the silence was not the path's fault
				last = time.Now()
			}
			lastTick = time.Now()
			stalled := !handing && rec.midRecord() && time.Since(last) >= stallAfter
			b, n := down, rec.records
			mu.Unlock()
			if stalled {
				age := time.Since(start)
				f.Freezes.Add(1)
				burst := f.Sel.Freeze(nid, w.vid, b, n, age)
				f.Emit(Event{"ev": "freeze", "v": w.vid, "port": t.port, "bytes": b, "records": n,
					"age_s": age.Round(100 * time.Millisecond).Seconds(), "burst": burst})
				f.Log(fmt.Sprintf("freeze on %s: %d B, %d TLS records, %.1fs; closing flow", w.vid, b, n, age.Seconds()))
				if burst {
					f.Log(fmt.Sprintf("freezes in a burst on %s: putting it aside in this network", w.vid))
				}
				// a reset, not a clean end: the app must see an error and ask again, never take a cut-off reply
				// for a whole one
				if tc, ok := c.(*net.TCPConn); ok {
					tc.SetLinger(0)
				}
				c.Close() // now, before closing the path makes the other direction end the app's side cleanly
				return
			}
		}
	}
}

// counted adds what passes through a writer to n.
type counted struct {
	w io.Writer
	n *atomic.Int64
}

func (c counted) Write(p []byte) (int, error) {
	k, err := c.w.Write(p)
	c.n.Add(int64(k))
	return k, err
}
