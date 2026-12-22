package sklad

// Client side: a sync client of the storage. One HTTP/2 connection (TLS that looks like a browser with a short
// one-packet hello), uploads only while there is something to send, one long download at a time.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtaci/smux"
	"golang.org/x/net/http2"
)

type Client struct {
	Base string // https://host:port
	Addr string // "ip:port" to connect to instead of looking the host up (empty: the host of Base)
	SNI  string
	Pin  []byte // SHA-256 of the server's certificate; nil = check it against the system roots
	Key  Key
	Logf func(string, ...any)

	once   sync.Once
	mu     sync.Mutex
	cur    *link
	closed bool
	last   time.Time        // a connection was last asked for
	idle   time.Duration    // hang up after so long without connections (0 = 90 s)
	speak  byte             // 0 = the newest; 1 and 2 as older apps did (tests)
	clock  atomic.Int64     // the server's clock minus ours, ns; learnt when it refuses a token
	now    func() time.Time // tests: a wrong clock
}

// link: one session with the server over a TCP connection of its own.
type link struct {
	mux     *smux.Session
	hc      *http.Client
	rx      atomic.Int64 // bytes received so far
	retired atomic.Bool  // takes no new connections; ends with the last one it has
	refused atomic.Bool  // the server did not like our clock; it is set right now
}

const (
	silence  = 2500 * time.Millisecond // a used session that gives no byte for so long after a request is dead
	dialMax  = 20 * time.Second
	pingIdle = 30 * time.Second // nothing received for so long: is the connection alive?
	pingWait = 8 * time.Second
	aheadMin = 256 << 10 // a download part that has brought so much: ask for the next one already
	aheadUp  = 4         // upload parts waiting for their answers
)

// hangUp: a client with nothing to sync hangs up; the next connection logs in again.
func (c *Client) hangUp(l *link, idleClose time.Duration) {
	for !l.mux.IsClosed() {
		time.Sleep(idleClose / 6)
		c.mu.Lock()
		busy := l.mux.NumStreams() > 0
		if busy && c.cur == l {
			c.last = time.Now()
		}
		idle := !busy && (l.retired.Load() || time.Since(c.last) > idleClose)
		if idle && c.cur == l {
			c.cur = nil
		}
		c.mu.Unlock()
		if idle {
			l.mux.Close()
		}
	}
}

// retire: new connections get a new session; the ones that l carries may go on.
func (c *Client) retire(l *link) {
	c.mu.Lock()
	defer c.mu.Unlock()
	l.retired.Store(true)
	if c.cur == l {
		c.cur = nil
	}
}

// Renew: the network has changed or the computer has slept.
func (c *Client) Renew() {
	c.mu.Lock()
	l := c.cur
	c.mu.Unlock()
	if l != nil {
		c.retire(l)
	}
}

func (c *Client) dialTLS(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
	if c.Addr != "" {
		addr = c.Addr
	}
	raw, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	cfg := &utls.Config{ServerName: c.SNI, NextProtos: []string{"h2", "http/1.1"}}
	if c.Pin != nil {
		cfg.InsecureSkipVerify = true
		cfg.VerifyPeerCertificate = func(certs [][]byte, _ [][]*x509.Certificate) error {
			if len(certs) == 0 {
				return errors.New("no certificate")
			}
			h := sha256.Sum256(certs[0])
			if !bytes.Equal(h[:], c.Pin) {
				return errors.New("certificate does not match the pin")
			}
			return nil
		}
	}
	u := utls.UClient(raw, cfg, utls.HelloCustom)
	if err := u.ApplyPreset(androidHello()); err != nil {
		raw.Close()
		return nil, err
	}
	if err := u.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	if p := u.ConnectionState().NegotiatedProtocol; p != "h2" {
		u.Close()
		return nil, fmt.Errorf("server speaks %q, not h2", p)
	}
	return u, nil
}

func (c *Client) init() {
	c.once.Do(func() {
		if c.Logf == nil {
			c.Logf = func(string, ...any) {}
		}
		if c.now == nil {
			c.now = time.Now
		}
	})
}

func (c *Client) req(ctx context.Context, l *link, method, path string, sid [16]byte, body io.Reader) (*http.Response, error) {
	r, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Authorization", "Bearer "+c.Key.Token(method, path, sid, c.now().Add(time.Duration(c.clock.Load()))))
	r.Header.Set("User-Agent", "Polka-Sync/3.2 (Android)")
	if method == "PUT" {
		r.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := l.hc.Do(r)
	if err != nil {
		return nil, err
	}
	want := 200
	if method == "PUT" {
		want = 201
	}
	if resp.StatusCode != want {
		resp.Body.Close()
		if resp.StatusCode == 401 {
			c.setClock(l, resp.Header.Get("Date"))
		}
		return nil, errors.New(resp.Status)
	}
	return resp, nil
}

// setClock: a token is good for 90 s, and clocks of phones and computers can be further off. The server says its time
// in every answer.
func (c *Client) setClock(l *link, date string) {
	t, err := http.ParseTime(date)
	if err != nil {
		return
	}
	d := t.Sub(c.now())
	if off := d - time.Duration(c.clock.Load()); off < skew/3 && off > -skew/3 {
		return // it was not the clock
	}
	c.clock.Store(int64(d))
	l.refused.Store(true)
	c.Logf("our clock is off by %v", (-d).Round(time.Second))
}

// partBody: one upload part: what is queued, until the part is big or old enough.
type partBody struct {
	q        *queue
	left     int
	deadline time.Time
}

func (p *partBody) Read(b []byte) (int, error) {
	if p.left <= 0 {
		return 0, io.EOF
	}
	n, err := p.q.read(b[:min(len(b), p.left)], p.deadline)
	if err == errTimeout {
		return 0, io.EOF
	}
	p.left -= n
	return n, err
}

// ended: a body that says when it has been read to its end
type ended struct {
	io.Reader
	once sync.Once
	ch   chan struct{}
}

func (e *ended) Read(b []byte) (int, error) {
	n, err := e.Reader.Read(b)
	if err != nil {
		e.once.Do(func() { close(e.ch) })
	}
	return n, err
}

func (c *Client) session() (l *link, used bool, err error) {
	c.init()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, false, errClosed
	}
	c.last = time.Now()
	if c.cur != nil && !c.cur.mux.IsClosed() {
		return c.cur, c.cur.rx.Load() > 0, nil // one that has only just begun is no reason to worry
	}
	l = &link{hc: &http.Client{Transport: &http2.Transport{DialTLSContext: c.dialTLS, ReadIdleTimeout: pingIdle, PingTimeout: pingWait, IdleConnTimeout: 20 * time.Second}}}
	var sid [16]byte
	rand.Read(sid[:])
	ctx, cancel := context.WithCancel(context.Background())
	out := newQueue(1 << 20)
	pr, pw := io.Pipe()
	stop := func() {
		cancel()
		out.Close()
		pw.CloseWithError(errClosed)
		pr.CloseWithError(errClosed)
	}
	conn, version := &pipeConn{r: pr, w: out, c: stop}, int(c.speak)
	if c.speak == 0 || c.speak == padVersion {
		out.Write([]byte{padVersion})
		conn.r, conn.w, version = &padReader{r: pr}, &padWriter{w: out}, 2
	}
	mux, err := smux.Client(conn, smuxConfig(version))
	if err != nil {
		stop()
		return nil, false, err
	}
	l.mux = mux
	fail := func(what string, n int, err error) {
		if ctx.Err() == nil { // else closed on purpose: nothing to say
			c.Logf("%s part %d: %v", what, n, err)
		}
		mux.Close()
	}
	id := hex.EncodeToString(sid[:])
	go func() { // uploads: the parts one after another, without waiting for the answer to each
		defer mux.Close()
		waiting := make(chan struct{}, aheadUp)
		for n := 0; ; n++ {
			if !out.wait() {
				return
			}
			body := &ended{ch: make(chan struct{}), Reader: &partBody{q: out, left: (256 << 10) * (1 + mrand.IntN(16)), deadline: time.Now().Add(time.Duration(10+mrand.IntN(20)) * time.Second)}}
			select {
			case waiting <- struct{}{}:
			case <-ctx.Done():
				return
			}
			go func(n int) {
				defer func() { <-waiting }()
				resp, err := c.req(ctx, l, "PUT", "/api/v1/upload/"+id+"/"+strconv.Itoa(n), sid, body)
				if err != nil {
					fail("upload", n, err)
					return
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}(n)
			select {
			case <-body.ch:
			case <-ctx.Done():
				return
			}
		}
	}()
	type answer struct {
		resp *http.Response
		err  error
	}
	ask := func(n int) chan answer {
		ch := make(chan answer, 1)
		go func() {
			resp, err := c.req(ctx, l, "GET", "/api/v1/download/"+id+"/"+strconv.Itoa(n), sid, nil)
			ch <- answer{resp, err}
		}()
		return ch
	}
	go func() { // downloads: while a part is full of data the next one is asked for ahead; the server keeps the order
		defer mux.Close()
		buf := make([]byte, 64<<10)
		var next chan answer
		for n := 0; ; n++ {
			if next == nil {
				next = ask(n)
			}
			a := <-next
			next = nil
			if a.err != nil {
				fail("download", n, a.err)
				return
			}
			for got := 0; ; {
				k, err := a.resp.Body.Read(buf)
				got += k
				l.rx.Add(int64(k))
				if next == nil && got >= aheadMin {
					next = ask(n + 1)
				}
				if k > 0 {
					if _, err := pw.Write(buf[:k]); err != nil {
						a.resp.Body.Close()
						return
					}
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					a.resp.Body.Close()
					fail("download", n, err)
					return
				}
			}
			a.resp.Body.Close()
		}
	}()
	c.cur = l
	if c.idle == 0 {
		c.idle = 90 * time.Second
	}
	go c.hangUp(l, c.idle)
	return l, false, nil
}

var errSilent = errors.New("the session is silent")

// Dial: a connection to addr ("host:port") through the server. A session that turns out to be dead (the network has
// changed, the operator has dropped the connection) is replaced at once.
func (c *Client) Dial(addr string) (net.Conn, error) {
	if len(addr) == 0 || len(addr) > 255 {
		return nil, errors.New("bad address")
	}
	for try := 0; ; try++ {
		l, used, err := c.session()
		if err != nil {
			return nil, err
		}
		st, err := l.open(addr, used)
		if err == nil {
			return st, nil
		}
		if err == errSilent {
			c.Logf("the connection is dead, making a new one")
		}
		// the server's own "no" is final; a dead session or a token refused for our clock is not
		if try >= 2 || err != errSilent && !l.refused.Load() && !(used && l.mux.IsClosed()) {
			return nil, err
		}
		c.retire(l)
	}
}

func (l *link) open(addr string, used bool) (net.Conn, error) {
	rx, t0 := l.rx.Load(), time.Now()
	st, err := l.mux.OpenStream()
	if err != nil {
		return nil, err
	}
	st.Write(append([]byte{byte(len(addr))}, addr...))
	var ok [1]byte
	wait := dialMax
	if used {
		wait = silence
	}
	for {
		st.SetReadDeadline(time.Now().Add(wait))
		n, err := st.Read(ok[:])
		if n == 1 && ok[0] == 0 {
			st.SetReadDeadline(time.Time{})
			return st, nil
		}
		if n == 0 && err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && time.Since(t0) < dialMax {
				if used && l.rx.Load() == rx {
					st.Close()
					return nil, errSilent
				}
				wait = dialMax - time.Since(t0) // slow, but alive
				continue
			}
		}
		st.Close()
		return nil, fmt.Errorf("server could not open %s", addr)
	}
}

// Open, Lost, Close: what the app's carrier needs (internal/app/boost.go). The device's core speaks VLESS inside; the
// server sends these streams to the relay's VLESS entry (Server.Target).
func (c *Client) Open(ctx context.Context) (net.Conn, error) { return c.Dial(TargetName) }

func (c *Client) Lost() time.Duration { return 0 }

func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	l := c.cur
	c.mu.Unlock()
	if l != nil {
		l.mux.Close()
	}
}
