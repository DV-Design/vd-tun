package vdcall

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Reverse mode: the device is a small TLS server and the VPS connects to it.
//
// Both sides talk over the ordinary VPN first: the device asks for a port, the VPS names one for a few seconds. The
// device sends a single SYN to it, which opens the NAT on the way. The VPS never answers that SYN.
//
// The quick way: the VPS connects at once from another port. The censor has never seen that pair of ports, so nothing has
// to be forgotten; it works where the NAT lets any port of a known host in, and the device listens for it.
//
// The slow way, for strict NATs: the VPS waits until the censor has forgotten the SYN (TSPU: 60 s, IMC 2022 paper, table
// 2) and connects from the port the SYN went to. The socket that sent the SYN still waits (simultaneous open): a
// strict NAT accepts only its sequence numbers. Keeping it waiting without repeats depends on the system, see hold_*.go;
// macOS gives up after 14 s or less, so there only the listener is left, which strict NATs cut off.

type ask struct {
	Auth string `json:"auth"`
	Want string `json:"want,omitempty"` // "call": the copy of a call (rtc.go) instead of a connection back
}
type answer struct {
	Port int    `json:"port,omitempty"`
	Wait int    `json:"wait,omitempty"` // seconds between the SYN and the connection
	Ev   string `json:"ev,omitempty"`   // "seen": the SYN has come; "fail": the VPS could not connect
}

func askAuth(secret []byte) string {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte("vdcall ready"))
	return hex.EncodeToString(h.Sum(nil))
}

// bound ties the inner sign-in to this very TLS connection: the VPS cannot check the certificate of a device
func bound(secret []byte, ekm func(string, []byte, int) ([]byte, error)) ([]byte, error) {
	k, err := ekm("EXPORTER-vdcall", nil, 32)
	if err != nil {
		return nil, err
	}
	h := hmac.New(sha256.New, secret)
	h.Write(k)
	return h.Sum(nil), nil
}

// Ready keeps connections made by the VPS at hand
type Ready struct {
	Host     string                                  // address of the VPS
	Ask      func(context.Context) (net.Conn, error) // a connection to its signalling service through the ordinary VPN
	Secret   []byte
	Spares   int           // how many to keep
	Life     time.Duration // a spare is replaced after this
	Log      func(string, ...any)
	NoListen bool // a firewall would ask the user

	Fails atomic.Int32 // attempts that failed in a row
	ctx   context.Context
	stop  context.CancelFunc
	cfg   *tls.Config
	spare chan *readyConn
	busy  atomic.Int32
	wg    sync.WaitGroup
}
type readyConn struct {
	c   *tls.Conn
	raw net.Conn
	t   time.Time
}

func (r *Ready) logf(f string, a ...any) {
	if r.Log != nil {
		r.Log(f, a...)
	}
}

// Start begins to prepare connections; the first one takes about as long as the VPS waits
func (r *Ready) Start() {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sn, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	t := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "WebRTC"}, NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().AddDate(0, 1, 0)}
	b, _ := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	r.cfg = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{b}, PrivateKey: k}}, MinVersion: tls.VersionTLS13, DynamicRecordSizingDisabled: true}
	r.spare = make(chan *readyConn, r.Spares+1)
	r.ctx, r.stop = context.WithCancel(context.Background())
	r.wg.Add(1)
	go r.run()
}

// Stop drops the spares; connections already in use stay
func (r *Ready) Stop() {
	r.stop()
	r.wg.Wait()
	for {
		select {
		case c := <-r.spare:
			c.raw.Close()
		default:
			return
		}
	}
}

// Have: spares at hand
func (r *Ready) Have() int { return len(r.spare) }

func (r *Ready) run() {
	defer r.wg.Done()
	var next time.Time
	for r.ctx.Err() == nil {
		select { // old spares go, the order in the channel is their age
		case c := <-r.spare:
			if time.Since(c.t) > r.Life {
				c.raw.Close()
			} else {
				r.put(c)
			}
		default:
		}
		if len(r.spare)+int(r.busy.Load()) < r.Spares && time.Now().After(next) {
			r.busy.Add(1)
			r.wg.Add(1)
			next = time.Now().Add(time.Duration(3+min(int(r.Fails.Load()), 10)*6) * time.Second)
			go func() {
				defer r.wg.Done()
				defer r.busy.Add(-1)
				if err := r.one(); err != nil {
					if r.ctx.Err() == nil {
						r.Fails.Add(1)
						r.logf("reverse connection: %v", err)
					}
					return
				}
				r.Fails.Store(0)
			}()
		}
		select {
		case <-time.After(time.Second):
		case <-r.ctx.Done():
		}
	}
}

func (r *Ready) put(c *readyConn) {
	select {
	case r.spare <- c:
	default:
		c.raw.Close()
	}
}

// one gets one connection from the VPS
func (r *Ready) one() error {
	ctx, cancel := context.WithTimeout(r.ctx, 3*time.Minute)
	defer cancel()
	sig, err := r.Ask(ctx)
	if err != nil {
		return fmt.Errorf("signal: %w", err)
	}
	defer sig.Close()
	defer context.AfterFunc(ctx, func() { sig.Close() })()
	sig.SetDeadline(time.Now().Add(8 * time.Second))
	if err := json.NewEncoder(sig).Encode(ask{Auth: askAuth(r.Secret)}); err != nil {
		return fmt.Errorf("signal: %w", err)
	}
	dec := json.NewDecoder(bufio.NewReader(sig))
	var a answer
	if err := dec.Decode(&a); err != nil {
		return fmt.Errorf("signal: %w", err)
	}
	if a.Port < 1024 || a.Port > 65535 || a.Wait < 0 || a.Wait > 150 {
		return errors.New("signal: bad answer")
	}
	k, err := knock(ctx, r.Host, a.Port, time.Duration(a.Wait)*time.Second, !r.NoListen)
	if err != nil {
		return err
	}
	defer k.close()
	defer context.AfterFunc(ctx, k.close)()
	sig.SetDeadline(time.Now().Add(5 * time.Second))
	var ev answer
	if err := dec.Decode(&ev); err != nil || ev.Ev != "seen" {
		return errors.New("the first packet has not reached the server")
	}
	sig.SetDeadline(time.Time{})
	fail := make(chan struct{})
	go func() { // the VPS says when it gave up; a lost signal connection changes nothing
		var e answer
		if dec.Decode(&e) == nil && e.Ev == "fail" {
			close(fail)
		}
	}()
	late := time.NewTimer(time.Duration(a.Wait)*time.Second + 15*time.Second)
	defer late.Stop()
	for {
		var c net.Conn
		select {
		case c = <-k.got:
		case <-fail:
			return errNoWay
		case <-late.C:
			return errNoWay
		case <-ctx.Done():
			return ctx.Err()
		}
		if h, _, _ := net.SplitHostPort(c.RemoteAddr().String()); h != r.Host {
			c.Close()
			continue
		}
		tune(c)
		t := tls.Server(c, r.cfg)
		c.SetDeadline(time.Now().Add(6 * time.Second))
		if err := t.Handshake(); err != nil { // a NAT in the way has let only a part through; the slow way may still come
			c.Close()
			r.logf("reverse handshake: %v", err)
			continue
		}
		c.SetDeadline(time.Time{})
		r.put(&readyConn{t, c, time.Now()})
		return nil
	}
}

var errNoWay = errors.New("the server could not connect to us")

// knocked: our SYN is out; connections of the VPS come to got
type knocked struct {
	got  chan net.Conn
	done chan struct{}
	once sync.Once
	ln   net.Listener
}

func (k *knocked) close() {
	k.once.Do(func() {
		close(k.done)
		if k.ln != nil {
			k.ln.Close()
		}
	})
}

func (k *knocked) give(c net.Conn) {
	select {
	case k.got <- c:
	case <-k.done:
		c.Close()
	}
}

// knock listens on a port and sends one SYN to the VPS from it
func knock(ctx context.Context, host string, port int, wait time.Duration, listen bool) (*knocked, error) {
	to := net.JoinHostPort(host, strconv.Itoa(port))
	u, err := net.Dial("udp4", to) // sends nothing: only tells our address on the way there
	if err != nil {
		return nil, err
	}
	ip := u.LocalAddr().(*net.UDPAddr).IP
	u.Close()
	k := &knocked{got: make(chan net.Conn), done: make(chan struct{})}
	var local *net.TCPAddr
	for i := 0; ; i++ {
		local = &net.TCPAddr{IP: ip, Port: 33000 + mrand.IntN(27000)}
		if !listen {
			break
		}
		lc := net.ListenConfig{Control: share}
		if k.ln, err = lc.Listen(ctx, "tcp4", local.String()); err == nil {
			break
		}
		if i >= 3 {
			return nil, err
		}
	}
	if k.ln != nil {
		go func() {
			for {
				c, err := k.ln.Accept()
				if err != nil {
					return
				}
				go k.give(c)
			}
		}()
	}
	hctx, cancel := context.WithCancel(context.Background())
	go func() { <-k.done; cancel() }()
	go func() {
		if c := hold(hctx, local, to, wait); c != nil {
			k.give(c)
		}
	}()
	return k, nil
}

// get gives a live spare
func (r *Ready) get(ctx context.Context) (*readyConn, error) {
	for {
		select {
		case c := <-r.spare:
			if time.Since(c.t) < r.Life {
				return c, nil
			}
			c.raw.Close()
		case <-r.ctx.Done():
			return nil, errors.New("reverse mode has ended")
		case <-ctx.Done():
			return nil, errors.New("no connection from the server at hand")
		}
	}
}
