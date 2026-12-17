package vdcall

// The copy of a call: UDP straight between the device and the server in Italy, as internet telephony does it. Who calls
// whom and the keys are agreed beforehand through the ordinary VPN (the part of the messenger's server). Then come STUN
// checks and at once packets shaped like SRTP: small ones as sound, large ones as picture. There is no DTLS handshake:
// telephony with keys in the signalling has none, and its fingerprint is what Snowflake was recognised by in Russia.
// Inside the "sound and picture" runs QUIC, which repairs losses. A stranger who knocks on the port gets no answer.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	mrand "math/rand/v2"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	mBinding        = 0x0001
	mBindingOK      = 0x0101
	aPriority       = 0x0024
	aUseCandidate   = 0x0025
	aFingerprint    = 0x8028
	aIceControlling = 0x802A

	soundMax = 300 // packets up to this size go as sound
	rtpHead  = 20  // header with the transport-cc extension
)

// track is one RTP stream of one direction
type track struct {
	ssrc uint32
	top  uint64 // highest index so far (the 16-bit number and how often it has wrapped, RFC 3711 3.3.1)
	any  bool
}

func (t *track) index(seq uint16) uint64 {
	if !t.any {
		return 1<<16 | uint64(seq)
	}
	v := t.top&^0xffff | uint64(seq)
	if v+0x8000 < t.top {
		v += 0x10000
	} else if v > t.top+0x8000 {
		v -= 0x10000
	}
	return v
}

// dress turns packets into SRTP look-alikes and back; AES-GCM, every direction has its own key
type dress struct {
	seal, open cipher.AEAD
	mu         sync.Mutex
	out        [2]track // sound, picture
	base       [2]uint32
	cc         uint16
	start      time.Time
	in         [2]track // one reader only
}

func ssrcs(key []byte, who string) (o [2]uint32) {
	for i := range o {
		h := hmac.New(sha256.New, key)
		h.Write([]byte{byte(i)})
		h.Write([]byte("ssrc " + who))
		o[i] = binary.BigEndian.Uint32(h.Sum(nil))
	}
	return
}

func gcm(key []byte, who string) cipher.AEAD {
	h := hmac.New(sha256.New, key)
	h.Write([]byte("media " + who))
	b, _ := aes.NewCipher(h.Sum(nil)[:16])
	g, _ := cipher.NewGCM(b)
	return g
}

func newDress(key []byte, me, peer string) *dress {
	d := &dress{seal: gcm(key, me), open: gcm(key, peer), start: time.Now(), cc: uint16(mrand.Uint32())}
	o, i := ssrcs(key, me), ssrcs(key, peer)
	for k := range d.out {
		d.out[k] = track{ssrc: o[k], top: 1<<16 | uint64(mrand.Uint32N(0x8000)), any: true}
		d.in[k].ssrc = i[k]
		d.base[k] = mrand.Uint32()
	}
	return d
}

func nonce(ssrc uint32, idx uint64) (n [12]byte) {
	binary.BigEndian.PutUint32(n[:], ssrc)
	binary.BigEndian.PutUint64(n[4:], idx)
	return
}

// wrap appends the packet to b
func (d *dress) wrap(b, p []byte) []byte {
	k, pad := 1, 0
	if len(p) <= soundMax {
		k, pad = 0, mrand.IntN(40)
	}
	d.mu.Lock()
	t := &d.out[k]
	t.top++
	idx, cc := t.top, d.cc
	d.cc++
	d.mu.Unlock()
	el := time.Since(d.start)
	h := len(b)
	b = append(b, 0x90, 111, byte(idx>>8), byte(idx), 0, 0, 0, 0, 0, 0, 0, 0, 0xBE, 0xDE, 0, 1, 0x31, byte(cc>>8), byte(cc), 0)
	ts := d.base[k]
	if k == 1 {
		ts += uint32(el/(time.Second/30)) * 3000
		b[h+1] = 96
		if len(p) < 1100 { // the last packet of a picture
			b[h+1] |= 0x80
		}
	} else {
		ts += uint32(el/(20*time.Millisecond)) * 960
	}
	binary.BigEndian.PutUint32(b[h+4:], ts)
	binary.BigEndian.PutUint32(b[h+8:], t.ssrc)
	at := len(b)
	b = append(b, p...)
	b = append(b, make([]byte, pad)...)
	b = append(b, byte(pad))
	n := nonce(t.ssrc, idx)
	return d.seal.Seal(b[:at], n[:], b[at:], b[h:at])
}

// unwrap gives the packet back, newest tells that nothing later has come before it
func (d *dress) unwrap(p []byte) (b []byte, newest bool) {
	if len(p) < rtpHead+17 || p[0] != 0x90 {
		return nil, false
	}
	ssrc := binary.BigEndian.Uint32(p[8:])
	for k := range d.in {
		t := &d.in[k]
		if t.ssrc != ssrc {
			continue
		}
		idx := t.index(get16(p[2:]))
		n := nonce(ssrc, idx)
		o, err := d.open.Open(nil, n[:], p[rtpHead:], p[:rtpHead])
		if err != nil || len(o) < 1+int(o[len(o)-1]) {
			return nil, false
		}
		if newest = !t.any || idx > t.top; newest {
			t.top, t.any = idx, true
		}
		return o[:len(o)-1-int(o[len(o)-1])], newest
	}
	return nil, false
}

// iceMsg is a STUN message with the integrity and the fingerprint of ICE
func iceMsg(typ uint16, tid [12]byte, pwd string, as ...attr) []byte {
	b := buildStun(typ, tid, []byte(pwd), as...)
	put16(b[2:], uint16(len(b)-20+8))
	c := crc32.ChecksumIEEE(b) ^ 0x5354554e
	b = append(b, aFingerprint>>8, aFingerprint&0xff, 0, 4)
	return binary.BigEndian.AppendUint32(b, c)
}

// leg is what QUIC takes for its socket
type leg struct {
	d    *dress
	in   chan []byte
	send func([]byte) error
	done chan struct{}
	once sync.Once
	tx   atomic.Int64 // when QUIC sent something last, and how much went both ways
	sum  atomic.Int64
	wake chan struct{}

	mu    sync.Mutex
	until time.Time
	moved chan struct{}
}

type legAddr struct{}

func (legAddr) Network() string { return "udp" }
func (legAddr) String() string  { return "call" }

func newLeg(d *dress, send func([]byte) error) *leg {
	return &leg{d: d, send: send, in: make(chan []byte, 4096), done: make(chan struct{}), wake: make(chan struct{}, 1), moved: make(chan struct{})}
}

func (l *leg) take(p []byte) {
	l.sum.Add(int64(len(p)))
	select {
	case l.in <- p:
	default: // like a full socket buffer
	}
}

func (l *leg) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		l.mu.Lock()
		u, m := l.until, l.moved
		l.mu.Unlock()
		var late <-chan time.Time
		if !u.IsZero() {
			d := time.Until(u)
			if d <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			t := time.NewTimer(d)
			defer t.Stop()
			late = t.C
		}
		select {
		case p := <-l.in:
			return copy(b, p), legAddr{}, nil
		case <-l.done:
			return 0, nil, net.ErrClosed
		case <-late:
		case <-m:
		}
	}
}

var bufs = sync.Pool{New: func() any { b := make([]byte, 0, 1600); return &b }}

func (l *leg) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-l.done:
		return 0, net.ErrClosed
	default:
	}
	b := bufs.Get().(*[]byte)
	*b = l.d.wrap((*b)[:0], p)
	l.send(*b) // what the network refuses is a lost packet
	bufs.Put(b)
	l.sum.Add(int64(len(p)))
	if n := time.Now().UnixNano(); n-l.tx.Swap(n) > int64(time.Second) {
		select {
		case l.wake <- struct{}{}:
		default:
		}
	}
	return len(p), nil
}
func (l *leg) Close() error        { l.once.Do(func() { close(l.done) }); return nil }
func (l *leg) LocalAddr() net.Addr { return legAddr{} }
func (l *leg) SetReadDeadline(t time.Time) error {
	l.mu.Lock()
	l.until = t
	close(l.moved)
	l.moved = make(chan struct{})
	l.mu.Unlock()
	return nil
}
func (l *leg) SetDeadline(t time.Time) error    { return l.SetReadDeadline(t) }
func (l *leg) SetWriteDeadline(time.Time) error { return nil }
func (l *leg) SetReadBuffer(int) error          { return nil } // the real socket has its own
func (l *leg) SetWriteBuffer(int) error         { return nil }

const callIdle = 12 * time.Minute // QUIC forgets a silent peer after this

func quicConf() *quic.Config {
	return &quic.Config{InitialPacketSize: uint16(1200 + mrand.IntN(40)), DisablePathMTUDiscovery: true, MaxIdleTimeout: callIdle,
		HandshakeIdleTimeout: 3 * time.Second, MaxIncomingStreams: 4096, MaxIncomingUniStreams: -1,
		InitialStreamReceiveWindow: 1 << 20, MaxStreamReceiveWindow: 8 << 20, InitialConnectionReceiveWindow: 2 << 20, MaxConnectionReceiveWindow: 16 << 20}
}

// qstream is a QUIC stream as a connection
type qstream struct {
	*quic.Stream
	c *quic.Conn
}

func (q qstream) LocalAddr() net.Addr  { return legAddr{} }
func (q qstream) RemoteAddr() net.Addr { return legAddr{} }
func (q qstream) CloseWrite() error    { return q.Stream.Close() }
func (q qstream) Close() error         { q.Stream.CancelRead(0); return q.Stream.Close() }

// ---- device

// Call is the device's side. The call begins with the first stream.
type Call struct {
	Host   string                                  // address of the server
	Ask    func(context.Context) (net.Conn, error) // its signalling service through the ordinary VPN
	Secret []byte
	Log    func(string, ...any)
	Rest   time.Duration // a call that carries next to nothing for so long ends; 0: 5 minutes

	mu    sync.Mutex // one at a time rings
	s     atomic.Pointer[ringing]
	since atomic.Int64 // ringing since
	slept atomic.Bool
	once  sync.Once
	ctx   context.Context
	end   context.CancelFunc
}

func (c *Call) init() { c.once.Do(func() { c.ctx, c.end = context.WithCancel(context.Background()) }) }

type ringing struct {
	uc   *net.UDPConn
	leg  *leg
	q    *quic.Conn
	lost atomic.Int64
	rx   atomic.Int64
	stop func()
}

const restBytes = 64 << 10

// Lost tells for how long the server has not answered although it should have
func (c *Call) Lost() time.Duration {
	t := c.since.Load()
	if s := c.s.Load(); t == 0 && s != nil {
		t = s.lost.Load()
	}
	if t == 0 {
		return 0
	}
	return time.Since(time.Unix(0, t))
}

// Slept: the last call ended because nobody spoke; the next stream begins a new one
func (c *Call) Slept() bool { return c.slept.Load() }

// Close hangs up; the object is of no use afterwards
func (c *Call) Close() {
	c.init()
	c.end()
	if s := c.s.Load(); s != nil {
		s.stop()
	}
}

func (c *Call) Open(ctx context.Context) (net.Conn, error) {
	c.init()
	s := c.s.Load()
	if s == nil || s.q.Context().Err() != nil {
		c.mu.Lock()
		if s = c.s.Load(); s == nil || s.q.Context().Err() != nil {
			c.since.Store(time.Now().UnixNano())
			rctx, cancel := context.WithTimeout(c.ctx, 8*time.Second)
			n, err := c.ring(rctx)
			cancel()
			c.since.Store(0)
			if err != nil {
				c.mu.Unlock()
				if c.Log != nil && c.ctx.Err() == nil {
					c.Log("no call: %v", err)
				}
				return nil, err
			}
			s = n
			c.s.Store(s)
			c.slept.Store(false)
			if c.ctx.Err() != nil { // closed meanwhile
				s.stop()
			}
		}
		c.mu.Unlock()
	}
	st, err := s.q.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return qstream{st, s.q}, nil
}

// offer is the server's half of the agreement
type offer struct {
	Port int    `json:"port"`
	User string `json:"user"` // of the server
	Me   string `json:"me"`   // of the device
	Pass string `json:"pass"`
	Key  string `json:"key"`
}

func (c *Call) ring(ctx context.Context) (*ringing, error) {
	sig, err := c.Ask(ctx)
	if err != nil {
		return nil, err
	}
	dl, _ := ctx.Deadline()
	sig.SetDeadline(dl)
	var o offer
	err = json.NewEncoder(sig).Encode(ask{Auth: askAuth(c.Secret), Want: "call"})
	if err == nil {
		err = json.NewDecoder(sig).Decode(&o)
	}
	sig.Close()
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(o.Key)
	if err != nil || len(key) < 32 || o.Port == 0 || len(o.Pass) < 16 {
		return nil, errors.New("the server does not take calls")
	}
	to, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(c.Host, strconv.Itoa(o.Port)))
	if err != nil {
		return nil, err
	}
	uc, err := net.DialUDP("udp4", nil, to)
	if err != nil {
		return nil, err
	}
	uc.SetReadBuffer(4 << 20)
	uc.SetWriteBuffer(1 << 20)
	s := &ringing{uc: uc}
	s.leg = newLeg(newDress(key, "device", "server"), func(b []byte) error { _, err := uc.Write(b); return err })
	s.stop = sync.OnceFunc(func() {
		if s.q != nil {
			s.q.CloseWithError(0, "")
		}
		s.leg.Close()
		uc.Close()
	})
	prio, role := make([]byte, 4), make([]byte, 8)
	binary.BigEndian.PutUint32(prio, 1845501695)
	rand.Read(role)
	check := func() {
		var tid [12]byte
		rand.Read(tid[:])
		uc.Write(iceMsg(mBinding, tid, o.Pass, attr{aUser, []byte(o.User + ":" + o.Me)}, attr{aIceControlling, role}, attr{aPriority, prio}, attr{aUseCandidate, nil}))
	}
	up := make(chan struct{})
	go func() { // reader
		defer s.leg.Close()
		b := make([]byte, 2048)
		first := sync.OnceFunc(func() { close(up) })
		for {
			n, err := uc.Read(b)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				select { // an ICMP message about one packet says nothing about the call
				case <-s.leg.done:
					return
				case <-time.After(20 * time.Millisecond):
				}
				continue
			}
			if m := parseIce(b[:n]); m != nil {
				if m.typ == mBindingOK && m.checks([]byte(o.Pass)) {
					s.rx.Store(time.Now().UnixNano())
					first()
				}
				continue
			}
			if p, _ := s.leg.d.unwrap(b[:n]); p != nil {
				s.rx.Store(time.Now().UnixNano())
				s.leg.take(p)
			}
		}
	}()
	for wait := 50 * time.Millisecond; ; wait = min(wait*2, 500*time.Millisecond) {
		check()
		select {
		case <-up:
		case <-time.After(wait):
			continue
		case <-ctx.Done():
			s.stop()
			return nil, errors.New("no answer over UDP")
		}
		break
	}
	// who is there is settled by the keys of this call, which only the two ends have
	s.q, err = quic.Dial(ctx, s.leg, legAddr{}, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"c"}, MinVersion: tls.VersionTLS13}, quicConf())
	if err != nil {
		s.stop()
		return nil, err
	}
	go c.watch(s, check)
	return s, nil
}

// watch notices a dead way within a second while there is something to carry, keeps the NAT open, and ends a call that
// nobody uses: holding one for hours would cost the battery and look like nothing people do.
func (c *Call) watch(s *ringing, check func()) {
	defer s.stop()
	rest := c.Rest
	if rest == 0 { // longer than messengers stay silent
		rest = 5 * time.Minute
	}
	asked := time.Time{} // the first check without an answer
	last := time.Now()
	mark, had := time.Now(), s.leg.sum.Load()
	for {
		now := time.Now()
		rx, tx := time.Unix(0, s.rx.Load()), time.Unix(0, s.leg.tx.Load())
		if !asked.IsZero() && rx.After(asked) {
			asked = time.Time{}
			s.lost.Store(0)
		}
		busy := now.Sub(tx) < 10*time.Second
		every := 25 * time.Second
		if busy {
			every = 2500 * time.Millisecond
		}
		silent := busy && tx.After(rx) && now.Sub(rx) > 600*time.Millisecond
		if !asked.IsZero() && now.Sub(last) > 200*time.Millisecond || asked.IsZero() && (silent || now.Sub(last) > every) {
			check()
			last = now
			if asked.IsZero() {
				asked = now
			}
		}
		if !asked.IsZero() && now.Sub(asked) > 500*time.Millisecond {
			s.lost.CompareAndSwap(0, asked.UnixNano())
		}
		if !asked.IsZero() && now.Sub(asked) > 20*time.Second {
			return
		}
		if n := s.leg.sum.Load(); n-had > restBytes {
			mark, had = now, n
		} else if now.Sub(mark) > rest {
			c.slept.Store(true)
			return
		}
		pause := 150 * time.Millisecond
		if asked.IsZero() && !busy {
			pause = max(every-now.Sub(last), pause)
		}
		select {
		case <-s.q.Context().Done():
			return
		case <-s.leg.wake:
		case <-time.After(pause):
		}
	}
}

func parseIce(b []byte) *stunMsg {
	if len(b) < 20 || b[0]&0xC0 != 0 {
		return nil
	}
	m, raw, err := readStun(bytes.NewReader(append([]byte(nil), b...)))
	if err != nil || len(raw) != len(b) {
		return nil
	}
	return m
}
