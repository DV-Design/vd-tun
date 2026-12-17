// Package vdcall is a tunnel that looks like a video call through a TURN server over TLS. See DESIGN.md.
package vdcall

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const (
	maxSend = 8 << 20 // sent but not confirmed plus not sent yet
	hdr     = 17      // len 2, flags 1, offset 6, ack 6, payload 2
	minPkt  = hdr + 1
	maxPkt  = 4096

	fFile = 1 // sender is in the "file in the call" phase: answer like an SCTP receiver does
	fMute = 2 // silence: the next packet may be 400 ms away
)

// pauses after which the connection is taken for frozen
const (
	callGap = 700 * time.Millisecond
	muteGap = 1500 * time.Millisecond
)

var ErrClosed = errors.New("session closed")

// Session is a reliable byte stream that outlives its TLS connections: everything the other side has not confirmed is
// sent again on the next connection, so a frozen or reset connection is a pause, not an error, for the flows inside.
type Session struct {
	mu    sync.Mutex
	rc    *sync.Cond // data to read
	wc    *sync.Cond // room to write
	wake  chan struct{}
	out   []byte // from offset base
	base  uint64 // first unconfirmed byte
	next  uint64 // first byte not sent on the current connection
	in    []byte
	rcvd  uint64 // bytes received in order
	err   error
	link  *link
	gen   int
	Stats Stats
	Last  time.Time // last packet from the peer
	used  time.Time // last user data in either direction
}

type Stats struct{ Links, Resent, OutWire, OutData, InWire, InData uint64 }

func NewSession() *Session {
	s := &Session{wake: make(chan struct{}, 1), Last: time.Now()}
	s.rc, s.wc = sync.NewCond(&s.mu), sync.NewCond(&s.mu)
	return s
}

func (s *Session) Read(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.in) == 0 {
		if s.err != nil {
			return 0, io.EOF
		}
		s.rc.Wait()
	}
	n := copy(b, s.in)
	s.in = s.in[n:]
	if len(s.in) == 0 {
		s.in = nil
	}
	return n, nil
}

func (s *Session) Write(b []byte) (int, error) {
	done := 0
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(b) > 0 {
		for len(s.out) >= maxSend && s.err == nil {
			s.wc.Wait()
		}
		if s.err != nil {
			return done, s.err
		}
		n := min(len(b), maxSend-len(s.out))
		s.out = append(s.out, b[:n]...)
		s.used = time.Now()
		b, done = b[n:], done+n
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
	return done, nil
}

func (s *Session) Close() error {
	s.mu.Lock()
	if s.err == nil {
		s.err = ErrClosed
	}
	l := s.link
	s.rc.Broadcast()
	s.wc.Broadcast()
	s.mu.Unlock()
	if l != nil {
		l.close()
	}
	return nil
}

func (s *Session) Received() uint64 { s.mu.Lock(); defer s.mu.Unlock(); return s.rcvd }

// idle: nothing to send, nothing unconfirmed, no data for d
func (s *Session) idle(d time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.out) == 0 && time.Since(s.used) > d
}
func (s *Session) backlog() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return int(s.base + uint64(len(s.out)) - s.next)
}

// confirmed drops what the peer has; from is where to send from on a new connection (or -1)
func (s *Session) confirmed(ack uint64) {
	if ack > s.base && ack <= s.base+uint64(len(s.out)) {
		s.out = s.out[ack-s.base:]
		s.base = ack
		if s.next < ack {
			s.next = ack
		}
		if len(s.out) == 0 {
			s.out = nil
		}
		s.wc.Broadcast()
	}
}

// attach moves the session to a new connection; peerHas is what the peer has received so far
func (s *Session) attach(l *link, peerHas uint64) {
	s.mu.Lock()
	old := s.link
	s.confirmed(peerHas)
	if s.next > s.base {
		s.Stats.Resent += s.next - s.base
	}
	s.next = s.base
	s.link = l
	s.gen++
	s.Stats.Links++
	s.Last = time.Now()
	s.mu.Unlock()
	if old != nil {
		old.close()
	}
}

// fill writes one packet of exactly len(p) bytes into p; returns the payload size, or false when l is not the current connection
func (s *Session) fill(l *link, p []byte, flags byte) (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.link != l { // the session has moved on
		return 0, false
	}
	off := s.next
	n := min(len(p)-hdr, int(s.base+uint64(len(s.out))-s.next))
	copy(p[hdr:], s.out[s.next-s.base:][:n])
	s.next += uint64(n)
	put16(p, uint16(len(p)-2))
	p[2] = flags
	put48(p[3:], off)
	put48(p[9:], s.rcvd)
	put16(p[15:], uint16(n))
	clear(p[hdr+n:])
	s.Stats.OutWire += uint64(len(p))
	s.Stats.OutData += uint64(n)
	return n, true
}

var errGap = errors.New("gap in the stream")

func (s *Session) take(p []byte) (flags byte, err error) {
	if len(p) < hdr {
		return 0, errGap
	}
	off, ack, n := get48(p[3:]), get48(p[9:]), int(get16(p[15:]))
	if hdr+n > len(p) {
		return 0, errGap
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Last = time.Now()
	s.Stats.InWire += uint64(len(p))
	s.confirmed(ack)
	if n > 0 {
		if off > s.rcvd {
			return 0, errGap
		}
		if skip := s.rcvd - off; skip < uint64(n) {
			s.in = append(s.in, p[hdr+int(skip):hdr+n]...)
			s.rcvd += uint64(n) - skip
			s.Stats.InData += uint64(n) - skip
			s.used = s.Last
			s.rc.Broadcast()
		}
	}
	return p[2], nil
}

func put16(b []byte, v uint16) { b[0], b[1] = byte(v>>8), byte(v) }
func get16(b []byte) uint16    { return uint16(b[0])<<8 | uint16(b[1]) }
func put48(b []byte, v uint64) {
	for i := 0; i < 6; i++ {
		b[i] = byte(v >> (40 - 8*i))
	}
}
func get48(b []byte) (v uint64) {
	for i := 0; i < 6; i++ {
		v = v<<8 | uint64(b[i])
	}
	return
}

type addr struct{}

func (addr) Network() string { return "vdcall" }
func (addr) String() string  { return "vdcall" }

func (s *Session) LocalAddr() net.Addr              { return addr{} }
func (s *Session) RemoteAddr() net.Addr             { return addr{} }
func (s *Session) SetDeadline(time.Time) error      { return nil }
func (s *Session) SetReadDeadline(time.Time) error  { return nil }
func (s *Session) SetWriteDeadline(time.Time) error { return nil }

func (s *Session) wakeUp() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}
