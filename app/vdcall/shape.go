package vdcall

import (
	_ "embed"
	"encoding/binary"
	"math"
	"math/rand/v2"
	"time"
)

// The shape of a call. The library holds packets (gap, size) of real Chrome calls recorded by refcap, one part per phase.
// The schedule is made of random pieces of the library with small random changes, so it never repeats and does not
// depend on the data. Data has three ways to show: the phase (quality of the video), a burst (a new slide), a file.
//
//go:embed shape.bin
var shapeBin []byte

type rec struct {
	dt   time.Duration
	size int
}

const (
	pMute = iota
	pAudio
	pV150
	pV600
	pV1500
	pV3500
	pV8000
	pScreen
	pFile
	pReply // small packets that answer a file
	nPhase
)

var library [nPhase][][]rec // phase -> recordings

func init() {
	b := shapeBin
	for len(b) >= 6 {
		ph, n := int(get16(b)), int(binary.BigEndian.Uint32(b[2:]))
		b = b[6:]
		rs := make([]rec, n)
		for i := range rs {
			rs[i] = rec{time.Duration(binary.BigEndian.Uint32(b)) * time.Microsecond, int(get16(b[4:]))}
			b = b[6:]
		}
		library[ph] = append(library[ph], rs)
	}
}

// Event is what to send next
type Event struct {
	At    time.Time
	Sizes []int
	File  bool
	Mute  bool
	Wake  bool // data may interrupt the wait
}

type Shaper struct {
	Max     int  // best video phase allowed
	NoBurst bool // schedule only, for tests
	rng     *rand.Rand
	phase   int
	block   []rec
	scale   float64
	at      time.Time
	since   time.Time // start of the phase
	used    float64   // share of the packets that data takes, smoothed
	busy    time.Time // data was last seen
	burst   int       // bytes left of a slide or a file
	file    bool
	sizes   []int
	slow    time.Time
	paced   time.Time
}

func NewShaper() *Shaper {
	now := time.Now()
	return &Shaper{Max: pV3500, rng: rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64())), phase: pV600, at: now, since: now, busy: now}
}

var slides = []int{24 << 10, 48 << 10, 96 << 10, 192 << 10, 384 << 10}

const fileStep = 1 << 20

func (s *Shaper) Speak(now time.Time) {
	s.busy = now
	if s.phase <= pAudio {
		s.set(pV600, now)
		s.at = now
	}
}

// Begin starts the schedule after the opening, with the quality the opening has reached (kbit/s)
func (s *Shaper) Begin(now time.Time, rate int) {
	p := pV150
	for _, r := range []int{350, 1000, 2500} {
		if rate > r && p < s.Max {
			p++
		}
	}
	s.at, s.busy = now, now
	s.set(p, now)
}

const burstFrom = 12 << 10 // more waiting data than this goes as a slide or a file

func (s *Shaper) set(p int, now time.Time) { s.phase, s.since, s.block, s.used = p, now, nil, 0.3 }

// Phase is for the tests and the log
func (s *Shaper) Phase() int { return s.phase }

func (s *Shaper) pick() rec {
	if len(s.block) == 0 {
		l := library[s.phase]
		r := l[s.rng.IntN(len(l))]
		n := min(len(r), 20+s.rng.IntN(120))
		i := s.rng.IntN(len(r) - n + 1)
		s.block, s.scale = r[i:i+n], math.Exp(s.rng.NormFloat64()*0.05)
	}
	r := s.block[0]
	s.block = s.block[1:]
	if r.size > 300 && r.size < 1120 { // video packets follow the size of their frame
		r.size = min(1148, int(float64(r.size)*s.scale)&^3)
	}
	if r.dt > 2*time.Millisecond {
		r.dt = time.Duration(float64(r.dt) * (0.96 + 0.08*s.rng.Float64()))
	}
	return r
}

func (s *Shaper) Next(now time.Time, backlog, peerFile int) Event {
	s.sizes = s.sizes[:0]
	if backlog > 0 {
		s.busy = now
	}
	if peerFile > 0 { // an SCTP receiver confirms every second packet
		r := library[pReply][0]
		for i := 0; i < peerFile; i += 2 {
			s.sizes = append(s.sizes, r[s.rng.IntN(len(r))].size)
		}
		s.busy = now
		return Event{At: now, Sizes: s.sizes}
	}
	if s.burst <= 0 && !s.NoBurst && backlog > burstFrom && now.After(s.slow) {
		s.file = backlog > slides[len(slides)-1]
		if s.burst = fileStep; !s.file {
			for _, v := range slides {
				if s.burst = v; v >= backlog {
					break
				}
			}
		}
	}
	if s.burst > 0 {
		p, n := pScreen, 6
		if s.file {
			p, n = pFile, 32
		}
		r := library[p][0]
		for i := 0; i < n && s.burst > 0; i++ {
			z := r[s.rng.IntN(len(r))].size
			s.sizes = append(s.sizes, z)
			s.burst -= z
		}
		at := now
		if !s.file { // a picture leaves in small portions, as the pacer of WebRTC does it
			if at = s.paced.Add(2 * time.Millisecond); at.Before(now) {
				at = now
			}
			s.paced = at
		}
		s.at = at
		return Event{At: at, Sizes: s.sizes, File: s.file}
	}
	// the quality follows the load slowly, like bandwidth estimation does
	age := now.Sub(s.since)
	idle := now.Sub(s.busy)
	switch {
	case s.phase >= pV150 && s.used > 0.6 && s.phase < s.Max && age > 700*time.Millisecond:
		s.set(s.phase+1, now)
	case s.phase > pV600 && s.used < 0.15 && age > 6*time.Second:
		s.set(s.phase-1, now)
	case s.phase == pV600 && idle > 8*time.Second, s.phase == pV150 && idle > 12*time.Second, s.phase == pAudio && idle > 15*time.Second:
		if age > 4*time.Second {
			s.set(s.phase-1, now)
		}
	case s.phase <= pAudio && backlog > 0:
		s.Speak(now)
	}
	r := s.pick()
	if s.at = s.at.Add(r.dt); now.Sub(s.at) > 100*time.Millisecond {
		s.at = now // the network held us, the missed packets are gone
	}
	fill := 0.0
	if backlog > 0 {
		fill = math.Min(1, float64(backlog)/float64(r.size))
	}
	s.used += (fill - s.used) * 0.02
	s.sizes = append(s.sizes, r.size)
	return Event{At: s.at, Sizes: s.sizes, Mute: s.phase <= pAudio, Wake: s.phase <= pAudio}
}

// Wrote tells how long the socket took the packets: a full socket means the network is slower than the call
func (s *Shaper) Wrote(d time.Duration) {
	if d > 250*time.Millisecond && s.burst <= 0 && s.phase > pV150 {
		s.set(s.phase-1, time.Now())
	}
}
