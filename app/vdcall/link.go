package vdcall

import (
	"bufio"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// link is one TLS connection that carries a session for a while
type link struct {
	s      *Session
	c      net.Conn // TLS
	r      *bufio.Reader
	shape  *Shaper
	done   chan struct{}
	once   sync.Once
	why    error
	peerF  atomic.Int32 // packets of the peer's file phase not answered yet
	rx     atomic.Int64
	rxN    atomic.Int32
	rxAt   [300]atomic.Int64 // when the first packets came, for the opening
	got    chan struct{}
	script []step       // the opening
	lastRx atomic.Int64 // unix nano
	gapMax atomic.Int64 // the longest pause the peer's schedule allows now
}

func newLink(s *Session, c net.Conn, r *bufio.Reader, sh *Shaper) *link {
	l := &link{s: s, c: c, r: r, shape: sh, done: make(chan struct{}), got: make(chan struct{}, 1)}
	l.lastRx.Store(time.Now().UnixNano())
	return l
}

func (l *link) close() { l.once.Do(func() { close(l.done); l.c.Close() }) }
func (l *link) fail(err error) { // why is read only after done
	l.once.Do(func() { l.why = err; close(l.done); l.c.Close() })
}

// reader takes packets until the connection ends
func (l *link) reader() {
	b := make([]byte, maxPkt+2)
	for {
		if _, err := io.ReadFull(l.r, b[:2]); err != nil {
			l.fail(err)
			return
		}
		n := int(get16(b)) + 2
		if n < hdr || n > maxPkt {
			l.fail(errGap)
			return
		}
		if _, err := io.ReadFull(l.r, b[2:n]); err != nil {
			l.fail(err)
			return
		}
		l.rx.Add(int64(n))
		l.lastRx.Store(time.Now().UnixNano())
		if i := l.rxN.Load(); int(i) < len(l.rxAt) {
			l.rxAt[i].Store(time.Now().UnixNano())
		}
		l.rxN.Add(1)
		select {
		case l.got <- struct{}{}:
		default:
		}
		f, err := l.s.take(b[:n])
		if err != nil {
			l.fail(err)
			return
		}
		if f&fMute != 0 {
			l.gapMax.Store(int64(muteGap))
		} else {
			l.gapMax.Store(int64(callGap))
		}
		if f&fFile != 0 {
			l.peerF.Add(1)
		}
	}
}

// writer sends what the shape says, when it says it; user data only fills the packets
func (l *link) writer() {
	t := time.NewTimer(0)
	defer t.Stop()
	b := make([]byte, maxPkt)
	if !l.open(l.script, b) {
		return
	}
	for {
		e := l.shape.Next(time.Now(), l.s.backlog(), int(l.peerF.Swap(0)))
		if d := time.Until(e.At); d > 200*time.Microsecond {
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
			t.Reset(d)
			wake := l.s.wake
			if !e.Wake {
				wake = nil
			}
			select {
			case <-t.C:
			case <-l.done:
				return
			case <-wake: // silence ends when somebody speaks
				l.shape.Speak(time.Now())
				continue
			}
		}
		var fl byte
		if e.File {
			fl |= fFile
		}
		if e.Mute {
			fl |= fMute
		}
		t0 := time.Now()
		for _, n := range e.Sizes {
			n = max(min(n, maxPkt), minPkt)
			if _, ok := l.s.fill(l, b[:n], fl); !ok {
				l.close()
				return
			}
			if _, err := l.c.Write(b[:n]); err != nil {
				l.fail(err)
				return
			}
		}
		l.shape.Wrote(time.Since(t0))
	}
}
