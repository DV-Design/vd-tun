package vdcall

import (
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"time"
)

// Openings: the first messages of real calls after the sign-in (ICE checks, DTLS, the first pictures). A connection follows
// one of them, both sides the same one; each message waits for what it waited for in the real call, so the timing is
// right at any distance to the server. Data travels inside these messages too.
//
//go:embed opening.bin
var openingBin []byte

type step struct {
	size, need int
	lag        time.Duration
}

var openings [][2][]step // up, down

func init() {
	for b := openingBin; len(b) >= 4; {
		var o [2][]step
		n := [2]int{int(get16(b)), int(get16(b[2:]))}
		b = b[4:]
		for d := range o {
			for i := 0; i < n[d]; i++ {
				o[d] = append(o[d], step{int(get16(b)), int(get16(b[2:])), time.Duration(binary.BigEndian.Uint32(b[4:])) * time.Microsecond})
				b = b[8:]
			}
		}
		openings = append(openings, o)
	}
}

// opening is chosen by the key of the sign-in: new for every connection, the same on both sides
func opening(key []byte, side int) []step {
	if len(openings) == 0 {
		return nil
	}
	h := sha256.Sum256(key)
	return openings[binary.BigEndian.Uint32(h[:])%uint32(len(openings))][side]
}

// free: after so many messages a call is up and a file or a new slide may come at any moment
const free = 60

// open plays the opening; false when the connection is over
func (l *link) open(st []step, b []byte) bool {
	prev := time.Now()
	rate, mark := 0, prev
	defer func() { l.shape.Begin(time.Now(), rate) }()
	for i, s := range st {
		if i >= free && l.s.backlog() > burstFrom {
			return true
		}
		n := max(min(s.size, maxPkt), minPkt)
		limit := time.NewTimer(600 * time.Millisecond)
	wait:
		for int(l.rxN.Load()) < s.need { // the other side is a little late or lost its way: do not wait for ever
			select {
			case <-l.got:
			case <-limit.C:
				break wait
			case <-l.done:
				limit.Stop()
				return false
			}
		}
		limit.Stop()
		base := prev
		if s.need > 0 {
			if t := time.Unix(0, l.rxAt[min(s.need, len(l.rxAt))-1].Load()); t.After(base) {
				base = t
			}
		}
		if !until(base.Add(s.lag), l.done) {
			return false
		}
		if _, ok := l.s.fill(l, b[:n], 0); !ok {
			l.close()
			return false
		}
		if _, err := l.c.Write(b[:n]); err != nil {
			l.fail(err)
			return false
		}
		prev = time.Now()
		if rate += s.size; i%40 == 39 && i+40 < len(st) {
			rate, mark = 0, prev
		} else if i == len(st)-1 {
			rate = int(float64(rate*8) / 1000 / time.Since(mark).Seconds())
		}
	}
	return true
}

// until waits exactly: the timers of Go are late by up to a millisecond, which shows between packets
func until(t time.Time, done chan struct{}) bool {
	if d := time.Until(t) - 1500*time.Microsecond; d > 0 {
		select {
		case <-time.After(d):
		case <-done:
			return false
		}
	}
	for d := time.Until(t); d > 80*time.Microsecond; d = time.Until(t) {
		nap(d - 60*time.Microsecond)
	}
	return true
}
