package selector

import "time"

// Policy: tunables. Defaults match the Python trial (ctl/bundle.py); a bundle may override them,
// except AllowDirect, which is the user's own choice.
type Policy struct {
	RaceK            int
	Stagger          time.Duration
	FirstReply       time.Duration
	MaxAttempts      int
	Stall            time.Duration
	ProbeEvery       time.Duration
	HalfLife         time.Duration
	Cooldown         time.Duration
	FreezeFlagN      int
	FreezeFlagWindow time.Duration
	FreezePenalty    float64
	RefreshEvery     time.Duration
	AllowDirect      bool
	// In a network where flows freeze (FreezeFlagN freezes within FreezeFlagWindow, any path) the watchdog and the
	// wait for a TLS server's first reply are shorter: mobile networks freeze in the morning and working hours.
	StallFast      time.Duration
	FirstReplyFast time.Duration
	// A burst: BurstN freezes of one path within BurstWindow (the operator acts on the client's flows together):
	// that path is put aside in this network for BurstCool.
	BurstN      int
	BurstWindow time.Duration
	BurstCool   time.Duration
}

func DefaultPolicy() Policy {
	return Policy{
		RaceK: 3, Stagger: 250 * time.Millisecond, FirstReply: 7 * time.Second, MaxAttempts: 6,
		Stall: 4 * time.Second, ProbeEvery: 180 * time.Second, HalfLife: 30 * time.Minute,
		Cooldown: 60 * time.Second, FreezeFlagN: 2, FreezeFlagWindow: 30 * time.Minute,
		FreezePenalty: 0.25, RefreshEvery: 6 * time.Hour,
		StallFast: 2500 * time.Millisecond, FirstReplyFast: 3 * time.Second,
		BurstN: 2, BurstWindow: 10 * time.Second, BurstCool: 10 * time.Minute,
	}
}

// Apply overrides from a bundle's "policy" object (seconds / milliseconds as in the Python names).
func (p *Policy) Apply(m map[string]interface{}) {
	f := func(k string) (float64, bool) {
		v, ok := m[k].(float64)
		return v, ok
	}
	if v, ok := f("race_k"); ok {
		p.RaceK = int(v)
	}
	if v, ok := f("stagger_ms"); ok {
		p.Stagger = time.Duration(v * float64(time.Millisecond))
	}
	sec := func(k string, d *time.Duration) {
		if v, ok := f(k); ok {
			*d = time.Duration(v * float64(time.Second))
		}
	}
	sec("first_reply_s", &p.FirstReply)
	sec("stall_s", &p.Stall)
	sec("probe_every_s", &p.ProbeEvery)
	sec("halflife_s", &p.HalfLife)
	sec("cooldown_s", &p.Cooldown)
	sec("freeze_flag_window_s", &p.FreezeFlagWindow)
	sec("refresh_every_s", &p.RefreshEvery)
	sec("stall_fast_s", &p.StallFast)
	sec("first_reply_fast_s", &p.FirstReplyFast)
	sec("burst_window_s", &p.BurstWindow)
	sec("burst_cool_s", &p.BurstCool)
	if v, ok := f("burst_n"); ok {
		p.BurstN = int(v)
	}
	if v, ok := f("max_attempts"); ok {
		p.MaxAttempts = int(v)
	}
	if v, ok := f("freeze_flag_n"); ok {
		p.FreezeFlagN = int(v)
	}
	if v, ok := f("freeze_penalty"); ok {
		p.FreezePenalty = v
	}
}

// Clamp keeps bundle-supplied values in sane ranges (a mistake in a bundle must not stop the app).
func (p *Policy) Clamp() {
	ci := func(v *int, lo, hi int) {
		if *v < lo {
			*v = lo
		} else if *v > hi {
			*v = hi
		}
	}
	cd := func(v *time.Duration, lo, hi time.Duration) {
		if *v < lo {
			*v = lo
		} else if *v > hi {
			*v = hi
		}
	}
	ci(&p.RaceK, 1, 8)
	ci(&p.MaxAttempts, 1, 32)
	ci(&p.FreezeFlagN, 1, 100)
	cd(&p.Stagger, 0, 5*time.Second)
	cd(&p.FirstReply, time.Second, 60*time.Second)
	cd(&p.Stall, time.Second, 120*time.Second)
	cd(&p.ProbeEvery, 15*time.Second, 24*time.Hour)
	cd(&p.HalfLife, time.Minute, 30*24*time.Hour)
	cd(&p.Cooldown, time.Second, time.Hour)
	cd(&p.FreezeFlagWindow, time.Minute, 24*time.Hour)
	cd(&p.RefreshEvery, 5*time.Minute, 7*24*time.Hour)
	cd(&p.StallFast, time.Second, p.Stall)
	cd(&p.FirstReplyFast, time.Second, p.FirstReply)
	ci(&p.BurstN, 2, 100)
	cd(&p.BurstWindow, time.Second, 10*time.Minute)
	cd(&p.BurstCool, 0, 24*time.Hour)
	if !(p.FreezePenalty > 0 && p.FreezePenalty <= 1) { // also catches NaN
		p.FreezePenalty = 0.25
	}
}

// P returns a copy of the current policy (safe while a refresh swaps it).
func (s *Selector) P() Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Policy
}

func (s *Selector) SetPolicy(p Policy) {
	s.mu.Lock()
	s.Policy = p
	s.mu.Unlock()
}
