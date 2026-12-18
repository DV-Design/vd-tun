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
	hc     *http.Client
	mu     sync.Mutex
	mux    *smux.Session
	closed bool
	last   time.Time     // a connection was last asked for
	idle   time.Duration // hang up after so long without connections (0 = 90 s)
	oldMux bool          // speak as the apps up to 0.4.5 did (tests)
}

// hangUp: a client with nothing to sync hangs up; the next connection logs in again.
func (c *Client) hangUp(mux *smux.Session, idleClose time.Duration) {
	for !mux.IsClosed() {
		time.Sleep(idleClose / 6)
		c.mu.Lock()
		if mux.NumStreams() > 0 {
			c.last = time.Now()
		}
		idle := time.Since(c.last) > idleClose
		if idle && c.mux == mux {
			c.mux = nil
		}
		c.mu.Unlock()
		if idle {
			mux.Close()
		}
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
	u := utls.UClient(raw, cfg, utls.HelloEdge_85)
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
		c.hc = &http.Client{Transport: &http2.Transport{DialTLSContext: c.dialTLS, ReadIdleTimeout: 0, IdleConnTimeout: 20 * time.Second}}
		if c.Logf == nil {
			c.Logf = func(string, ...any) {}
		}
	})
}

func (c *Client) req(ctx context.Context, method, path string, sid [16]byte, body io.Reader) (*http.Response, error) {
	r, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Authorization", "Bearer "+c.Key.Token(method, path, sid, time.Now()))
	r.Header.Set("User-Agent", "Polka-Sync/3.2 (Android)")
	if method == "PUT" {
		r.Header.Set("Content-Type", "application/octet-stream")
	}
	return c.hc.Do(r)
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

func (c *Client) version() int {
	if c.oldMux {
		return 1
	}
	return 2
}

func (c *Client) session() (*smux.Session, error) {
	c.init()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, errClosed
	}
	c.last = time.Now()
	if c.mux != nil && !c.mux.IsClosed() {
		return c.mux, nil
	}
	var sid [16]byte
	rand.Read(sid[:])
	ctx, cancel := context.WithCancel(context.Background())
	out := newQueue(1 << 20)
	pr, pw := io.Pipe()
	stop := func() { cancel(); out.Close(); pw.CloseWithError(errClosed); pr.CloseWithError(errClosed) }
	mux, err := smux.Client(&pipeConn{r: pr, w: out, c: stop}, smuxConfig(c.version()))
	if err != nil {
		stop()
		return nil, err
	}
	id := hex.EncodeToString(sid[:])
	go func() { // uploads
		defer mux.Close()
		for n := 0; ; n++ {
			if !out.wait() {
				return
			}
			body := &partBody{q: out, left: (256 << 10) * (1 + mrand.IntN(16)), deadline: time.Now().Add(time.Duration(10+mrand.IntN(20)) * time.Second)}
			resp, err := c.req(ctx, "PUT", "/api/v1/upload/"+id+"/"+strconv.Itoa(n), sid, body)
			if err != nil || resp.StatusCode != 201 {
				if err == nil {
					resp.Body.Close()
					err = errors.New(resp.Status)
				}
				if ctx.Err() == nil { // closed on purpose: nothing to say
					c.Logf("upload part %d: %v", n, err)
				}
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}()
	go func() { // downloads
		defer mux.Close()
		for n := 0; ; n++ {
			resp, err := c.req(ctx, "GET", "/api/v1/download/"+id+"/"+strconv.Itoa(n), sid, nil)
			if err != nil || resp.StatusCode != 200 {
				if err == nil {
					resp.Body.Close()
					err = errors.New(resp.Status)
				}
				if ctx.Err() == nil { // closed on purpose: nothing to say
					c.Logf("download part %d: %v", n, err)
				}
				return
			}
			_, err = io.Copy(pw, resp.Body)
			resp.Body.Close()
			if err != nil {
				if ctx.Err() == nil { // closed on purpose: nothing to say
					c.Logf("download part %d: %v", n, err)
				}
				return
			}
		}
	}()
	c.mux = mux
	if c.idle == 0 {
		c.idle = 90 * time.Second
	}
	go c.hangUp(mux, c.idle)
	return mux, nil
}

// Dial: a connection to addr ("host:port") through the server.
func (c *Client) Dial(addr string) (net.Conn, error) {
	if len(addr) == 0 || len(addr) > 255 {
		return nil, errors.New("bad address")
	}
	mux, err := c.session()
	if err != nil {
		return nil, err
	}
	st, err := mux.OpenStream()
	if err != nil {
		return nil, err
	}
	st.Write(append([]byte{byte(len(addr))}, addr...))
	st.SetReadDeadline(time.Now().Add(20 * time.Second))
	var ok [1]byte
	if _, err := io.ReadFull(st, ok[:]); err != nil || ok[0] != 0 {
		st.Close()
		return nil, fmt.Errorf("server could not open %s", addr)
	}
	st.SetReadDeadline(time.Time{})
	return st, nil
}

// Open, Lost, Close: what the app's carrier needs (internal/app/boost.go). The device's core speaks VLESS inside; the
// server sends these streams to the relay's VLESS entry (Server.Target).
func (c *Client) Open(ctx context.Context) (net.Conn, error) { return c.Dial(TargetName) }

func (c *Client) Lost() time.Duration { return 0 }

func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	m := c.mux
	c.mu.Unlock()
	if m != nil {
		m.Close()
	}
}
