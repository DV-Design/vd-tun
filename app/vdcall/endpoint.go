package vdcall

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtaci/smux"
)

//go:embed hello.hex
var helloHex string // ClientHello of Chrome's WebRTC stack (turns:), recorded by refcap

func muxConfig() *smux.Config {
	c := smux.DefaultConfig()
	c.Version, c.KeepAliveDisabled = 2, true
	c.MaxFrameSize, c.MaxReceiveBuffer, c.MaxStreamBuffer = 32<<10, 16<<20, 4<<20
	return c
}

// UserID is what the server knows a key by
func UserID(secret []byte) (id [5]byte) {
	h := sha256.Sum256(append([]byte("vdcall user "), secret...))
	copy(id[:], h[:])
	return
}

// ---- client

type Client struct {
	Addr   string // host:port
	SNI    string
	Secret []byte
	Roots  *x509.CertPool
	Long   bool // post-quantum key share as in today's Chrome (two packets); default is the one-packet hello of older WebRTC apps
	Log    func(string, ...any)
	Hang   time.Duration // a call with nobody speaking ends after this, the next data makes a new one; 0: 60 s
	Back   *Ready        // reverse mode: the server connects to us
	Dial   func(ctx context.Context, network, addr string) (net.Conn, error)

	mu     sync.Mutex
	s      *Session
	m      *smux.Session
	closed bool
	stop   context.CancelFunc
	lost   atomic.Int64 // unix nano since when there is no live connection although one is needed; 0: fine
	Moves  atomic.Int64
}

// Lost tells for how long the session has been without a live connection (0: it has one, or nobody needs it)
func (c *Client) Lost() time.Duration {
	if t := c.lost.Load(); t != 0 {
		return time.Since(time.Unix(0, t))
	}
	return 0
}

// Close ends the session and everything inside it
func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.m != nil {
		c.stop()
		c.m.Close()
		c.s.Close()
	}
}

func (c *Client) spec() (*utls.ClientHelloSpec, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(helloHex))
	if err != nil {
		return nil, err
	}
	sp, err := (&utls.Fingerprinter{AllowBluntMimicry: true}).FingerprintClientHello(raw)
	if err != nil || c.Long {
		return sp, err
	}
	for _, e := range sp.Extensions {
		switch x := e.(type) {
		case *utls.SupportedCurvesExtension:
			x.Curves = without(x.Curves, utls.X25519MLKEM768)
		case *utls.KeyShareExtension:
			k := x.KeyShares[:0]
			for _, s := range x.KeyShares {
				if s.Group != utls.X25519MLKEM768 {
					k = append(k, s)
				}
			}
			x.KeyShares = k
		}
	}
	return sp, nil
}
func without(c []utls.CurveID, d utls.CurveID) (o []utls.CurveID) {
	for _, x := range c {
		if x != d {
			o = append(o, x)
		}
	}
	return
}

func (c *Client) connect(ctx context.Context, s *Session, sid [10]byte) (*link, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if c.Back != nil {
		rc, err := c.Back.get(ctx)
		if err != nil {
			return nil, err
		}
		st := rc.c.ConnectionState()
		k, err := bound(c.Secret, st.ExportKeyingMaterial)
		if err != nil {
			rc.c.Close()
			return nil, err
		}
		late := time.AfterFunc(2*time.Second, func() { rc.raw.Close() }) // a spare that died quietly
		r, op, err := clientAuth(rc.c, hello{UserID(c.Secret), sid, s.Received()}, k)
		late.Stop()
		if err != nil {
			rc.c.Close()
			return nil, err
		}
		l := newLink(s, rc.c, r, NewShaper())
		l.script = op
		return l, nil
	}
	d := c.Dial
	if d == nil {
		d = (&net.Dialer{}).DialContext
	}
	raw, err := d(ctx, "tcp", c.Addr)
	if err != nil {
		return nil, err
	}
	tune(raw)
	sp, err := c.spec()
	if err != nil {
		raw.Close()
		return nil, err
	}
	t := utls.UClient(raw, &utls.Config{ServerName: c.SNI, RootCAs: c.Roots, DynamicRecordSizingDisabled: true}, utls.HelloCustom)
	if err = t.ApplyPreset(sp); err == nil {
		err = t.HandshakeContext(ctx)
	}
	if err != nil {
		raw.Close()
		return nil, err
	}
	r, op, err := clientAuth(t, hello{UserID(c.Secret), sid, s.Received()}, c.Secret)
	if err != nil {
		t.Close()
		return nil, err
	}
	l := newLink(s, t, r, NewShaper())
	l.script = op
	return l, nil
}

// Open gives a stream; the session starts with the first one
func (c *Client) Open(ctx context.Context) (net.Conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	if c.m == nil || c.m.IsClosed() {
		if c.stop != nil {
			c.stop()
		}
		s := NewSession()
		var sid [10]byte
		rand.Read(sid[:])
		m, err := smux.Client(s, muxConfig())
		if err != nil {
			c.mu.Unlock()
			return nil, err
		}
		run, stop := context.WithCancel(context.Background())
		c.s, c.m, c.stop = s, m, stop
		go c.keep(run, s, m, sid)
	}
	m := c.m
	c.mu.Unlock()
	return m.OpenStream()
}

// keep holds a live connection under the session
func (c *Client) keep(ctx context.Context, s *Session, m *smux.Session, sid [10]byte) {
	defer m.Close()
	defer s.Close()
	defer c.lost.Store(0)
	var l *link
	bad, wait, slack := time.Time{}, 100*time.Millisecond, 1.0
	hang, short := c.Hang, 0
	if hang == 0 {
		hang = time.Minute
	}
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for ctx.Err() == nil && !m.IsClosed() {
		why := ""
		if l == nil {
			why = "start"
		} else {
			select {
			case <-l.done:
				why = "closed: " + errText(l.why)
			case <-tick.C:
				if q := time.Since(time.Unix(0, l.lastRx.Load())); q > time.Duration(slack*float64(max(l.gapMax.Load(), int64(callGap)))) {
					why = "silent for " + q.Round(time.Millisecond).String()
				}
			}
		}
		if why == "" {
			if s.idle(hang) {
				select { // an old signal
				case <-s.wake:
				default:
				}
				if !s.idle(hang) {
					s.wakeUp()
					continue
				}
				l.close()
				l = nil
				select {
				case <-s.wake:
				case <-ctx.Done():
				case <-m.CloseChan():
				}
				s.wakeUp()
			}
			continue
		}
		if l != nil { // connections that die young one after another: somebody cuts them all, do not make a storm
			if l.rx.Load() > 256<<10 {
				short = 0
			} else if short++; short > 2 {
				if l.rx.Load() == 0 && s.Received() > 0 { // accepted, then closed at once: the server has forgotten this session
					return
				}
				select {
				case <-time.After(min(time.Duration(250<<min(short, 6))*time.Millisecond, 10*time.Second)):
				case <-ctx.Done():
				}
			}
		}
		before := int64(0)
		if l != nil {
			before = l.rx.Load()
		}
		c.lost.CompareAndSwap(0, time.Now().UnixNano())
		n, err := c.connect(ctx, s, sid)
		if l != nil && l.rx.Load() > before && !isDone(l) { // it was only slow: keep it, be more patient
			slack = min(slack*1.5, 4)
			c.lost.Store(0)
			if n != nil {
				n.close()
			}
			continue
		}
		if err != nil {
			if bad.IsZero() {
				bad = time.Now()
			}
			if c.Log != nil {
				c.Log("connect: %v (%s)", err, why)
			}
			if time.Since(bad) > 60*time.Second {
				return
			}
			time.Sleep(wait)
			wait = min(wait*2, 3*time.Second)
			continue
		}
		if l != nil {
			c.Moves.Add(1)
			if c.Log != nil {
				c.Log("moved to a new connection after %d KB (%s)", before/1024, why)
			}
		}
		bad, wait = time.Time{}, 100*time.Millisecond
		s.attach(n, 0)
		c.lost.Store(0)
		go n.reader()
		go n.writer()
		l = n
	}
}

func isDone(l *link) bool {
	select {
	case <-l.done:
		return true
	default:
		return false
	}
}
func errText(e error) string {
	if e == nil {
		return "-"
	}
	return e.Error()
}

// Session is for the log
func (c *Client) Stats() (st Stats) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.s != nil {
		c.s.mu.Lock()
		st = c.s.Stats
		c.s.mu.Unlock()
	}
	return
}

// Pipe copies both ways until both are done
func Pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(d, s net.Conn) {
		io.CopyBuffer(struct{ io.Writer }{d}, struct{ io.Reader }{s}, make([]byte, 32<<10))
		if t, ok := d.(interface{ CloseWrite() error }); ok {
			t.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	select {
	case <-done:
	case <-time.After(30 * time.Second):
	}
	a.Close()
	b.Close()
}
