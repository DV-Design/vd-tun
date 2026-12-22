package app

// The two carriers of our own (package vdcall) and the boost.
//
// "call": a reserve path to the relay that looks like a video call. The selector takes it when the usual paths fail.
//
// "sklad": a reserve path to the relay that looks like the sync client of a cloud storage (package
// sklad); also taken when the usual paths fail.
//
// "back": the boost. The computer works through the usual paths from the first second. In the background it asks the
// server in Italy, through them, to connect to it (see vdcall/reverse.go); that takes a little over a minute. When the
// (When that cannot be done in this network, the copy of a call over UDP is tried, see vdcall/rtc.go.) When the
// connection has come and is not slower than the way via Russia, new connections go through it first. Connections that
// are open stay where they are. When it goes silent, the network changes or the user forbids direct paths, it is
// dropped at once and everything goes the usual way. Where the ordinary direct paths work and are fast, they are the
// boost and no server connection is asked for.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"tunnelapp/internal/bundle"
	"tunnelapp/internal/front"
	"tunnelapp/internal/sysbin"
	"tunnelapp/sklad"
	"tunnelapp/vdcall"
)

var (
	BoostURL        = "https://speed.cloudflare.com/__down?bytes=2000000"
	boostSize int64 = 2000000
	// the fast way must give at least this share of the speed via Russia
	boostRatio  = 0.5
	boostFirst  = 110 * time.Second // the first connection: the server waits 65 s, one more try fits in
	boostSilent = 2500 * time.Millisecond
	boostTick   = 250 * time.Millisecond
	boostSettle = 4 * time.Second // after the start or a new network, before asking
	boostAgain  = []time.Duration{2 * time.Minute, 10 * time.Minute, 30 * time.Minute}
	boostSoon   = 20 * time.Second
	boostSpares = 2
)

// opener gives streams to the server
type opener interface {
	Open(context.Context) (net.Conn, error)
	Lost() time.Duration // silent for so long
	Close()
}

// carrier: a local port that the core dials instead of the server, and what carries its connections
type carrier struct {
	id   string
	via  bundle.Via
	key  []byte
	ln   net.Listener
	cl   atomic.Pointer[opener]
	once sync.Once
}

func (c *carrier) serve() {
	for {
		n, err := c.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go func() {
			cl := c.cl.Load()
			if cl == nil {
				n.Close()
				return
			}
			st, err := (*cl).Open(context.Background())
			if err != nil {
				n.Close()
				return
			}
			vdcall.Pipe(n, st)
		}()
	}
}

func (c *carrier) set(n opener) {
	var p *opener
	if n != nil {
		p = &n
	}
	if old := c.cl.Swap(p); old != nil {
		(*old).Close()
	}
}

func (c *carrier) close() {
	c.once.Do(func() { c.ln.Close() })
	c.set(nil)
}

type boost struct {
	mu       sync.Mutex
	carriers map[string]*carrier
	on       atomic.Bool
	trying   atomic.Bool
	kick     chan struct{}
	needFW   atomic.Bool // Windows: the firewall would have to be asked first
}

// setCarriers opens the local ports of the profile's carriers; the ones that have not changed go on as they are.
func (a *App) setCarriers(vs []bundle.Variant) {
	b := &a.boost
	b.mu.Lock()
	defer b.mu.Unlock()
	keep := map[string]*carrier{}
	for _, v := range vs {
		if v.Via == nil || a.Cores.Forward(v.ID) == 0 {
			continue
		}
		if old := b.carriers[v.ID]; old != nil && old.via.Kind == v.Via.Kind && old.via.Addr == v.Via.Addr && old.via.SNI == v.Via.SNI && old.via.Key == v.Via.Key {
			keep[v.ID] = old
			continue
		}
		key, err := base64.StdEncoding.DecodeString(v.Via.Key)
		if _, _, e := net.SplitHostPort(v.Via.Addr); err != nil || e != nil || len(key) < 16 || (v.Via.Kind != "call" && v.Via.Kind != "back" && v.Via.Kind != "sklad") {
			Logf("variant %s: bad carrier settings", v.ID)
			continue
		}
		if old := b.carriers[v.ID]; old != nil {
			old.close()
			delete(b.carriers, v.ID)
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", a.Cores.Forward(v.ID)))
		if err != nil {
			Logf("variant %s: %v", v.ID, err)
			continue
		}
		c := &carrier{id: v.ID, via: *v.Via, key: key, ln: ln}
		if c.via.Kind == "call" {
			c.set(&vdcall.Client{Addr: c.via.Addr, SNI: c.via.SNI, Secret: key, Hang: 30 * time.Second, Log: a.callLog("call")})
		}
		if c.via.Kind == "sklad" { // looks like the sync client of a cloud storage (package sklad)
			c.set(&sklad.Client{Base: "https://" + c.via.SNI, Addr: c.via.Addr, SNI: c.via.SNI, Key: sklad.DeriveKey(key), Logf: a.callLog("sklad")})
		}
		go c.serve()
		keep[v.ID] = c
	}
	for id, c := range b.carriers {
		if keep[id] != c {
			c.close()
		}
	}
	b.carriers = keep
}

// renewCarriers: the network has changed or the computer has slept; the old connections are probably dead.
func (a *App) renewCarriers() {
	a.boost.mu.Lock()
	defer a.boost.mu.Unlock()
	for _, c := range a.boost.carriers {
		if cl := c.cl.Load(); cl != nil {
			if r, ok := (*cl).(interface{ Renew() }); ok {
				r.Renew()
			}
		}
	}
}

func (a *App) closeCarriers() {
	a.boost.mu.Lock()
	defer a.boost.mu.Unlock()
	for _, c := range a.boost.carriers {
		c.close()
	}
	a.boost.carriers = nil
}

func (a *App) callLog(what string) func(string, ...any) {
	var last atomic.Int64
	return func(f string, v ...any) {
		if n := time.Now().Unix(); n-last.Swap(n) >= 5 { // a storm of errors is one line
			Logf(what+": "+f, v...)
		}
	}
}

func (a *App) backCarrier() *carrier {
	a.boost.mu.Lock()
	defer a.boost.mu.Unlock()
	for _, c := range a.boost.carriers {
		if c.via.Kind == "back" {
			return c
		}
	}
	return nil
}

// Boost for the screens: "on" (traffic goes straight to Italy: by the connection the server made, or by an ordinary
// direct path that is as fast), "trying" (being prepared), "off".
func (a *App) Boost() string {
	if !a.AllowDirect() {
		return "off"
	}
	if fast, _ := a.Sel.DirectFast(a.NetID()); fast || a.boost.on.Load() {
		return "on"
	}
	if a.boost.trying.Load() {
		return "trying"
	}
	return "off"
}

func (a *App) inUse() bool { return a.cfg.External || a.Mode() != ModeOff }

// boostWanted: the server's connection makes sense here and now
func (a *App) boostWanted() bool {
	if !a.AllowDirect() || !a.inUse() || a.HealthyPaths() == 0 {
		return false
	}
	if fast, rated := a.Sel.DirectFast(a.NetID()); fast || (a.hasDirect() && !rated && !a.directDown()) {
		return false // direct paths do it already, or are still being checked
	}
	return true
}

func (a *App) directDown() bool { d, _, _, _ := a.Sel.DirectDown(a.NetID()); return d }

// outAddr: our address on the way to the server; asks nobody, sends nothing
func outAddr(server string) string {
	c, err := net.Dial("udp4", server)
	if err != nil {
		return ""
	}
	defer c.Close()
	h, _, _ := net.SplitHostPort(c.LocalAddr().String())
	return h
}

// kickBoost: something has changed (network, the user's switch): look now, forget the pauses
func (a *App) kickBoost() {
	select {
	case a.boost.kick <- struct{}{}:
	default:
	}
}

func (a *App) boostLoop(ctx context.Context) {
	fails := 0
	var next time.Time
	nid := ""
	liked := map[string]string{} // network -> the way that worked there
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.boost.kick:
			fails, next = 0, time.Time{}
		case <-time.After(time.Second):
		}
		if n := a.NetID(); n != nid {
			nid, fails, next = n, 0, time.Now().Add(boostSettle)
		}
		c := a.backCarrier()
		if c == nil || time.Now().Before(next) || !a.boostWanted() {
			continue
		}
		var worked bool
		var err error
		for _, way := range boostWays(liked[nid], runtime.GOOS) {
			worked, err = a.boostOnce(ctx, c, nid, way, func() { liked[nid] = way })
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, errMoved) || errors.Is(err, errOff) || worked {
				break
			}
			Logf("boost (%s): %v", way, err)
		}
		if a.NetID() != nid {
			Logf("boost: off, the network has changed")
			continue
		}
		if errors.Is(err, errMoved) { // says nothing about the new network
			Logf("boost: %v", err)
			fails, next = 0, time.Now().Add(boostSettle)
			continue
		}
		if worked { // it was good for a while: try again soon
			fails, next = 0, time.Now().Add(boostSoon)
			Logf("boost: %v; next try in %s", err, boostSoon)
			continue
		}
		pause := boostAgain[min(fails, len(boostAgain)-1)]
		fails++
		next = time.Now().Add(pause)
		Logf("boost: %v; next try in %s", err, pause)
	}
}

var (
	errMoved = errors.New("the network has changed")
	errOff   = errors.New("switched off")
)

const (
	wayBack = "back" // the server connects to us
	wayCall = "call" // the copy of a call over UDP
)

// boostWays: what to try in this network, in order. On a Mac only the call: its kernel does not wait long enough for the
// server's connection.
func boostWays(liked, system string) []string {
	switch {
	case system == "darwin":
		return []string{wayCall}
	case liked == wayCall:
		return []string{wayCall, wayBack}
	}
	return []string{wayBack, wayCall}
}

// usable leaves out what has not been seen working on this system. Windows: our own carriers have never run on a real
// computer, so it keeps the ordinary paths (the direct one among them) until they have.
func usable(vs []bundle.Variant, system string) []bundle.Variant {
	if system != "windows" {
		return vs
	}
	var out []bundle.Variant
	for _, v := range vs {
		if v.Via == nil || v.Via.Kind == "sklad" { // sklad: an ordinary TLS connection, no socket tricks
			out = append(out, v)
		}
	}
	return out
}

// boostOnce prepares the connection, uses it while it is good and says why it ended
func (a *App) boostOnce(ctx context.Context, c *carrier, nid, way string, good func()) (worked bool, err error) {
	b := &a.boost
	b.trying.Store(true)
	defer b.trying.Store(false)
	host, _, _ := net.SplitHostPort(c.via.Addr)
	addr := outAddr(c.via.Addr)
	ask := func(ctx context.Context) (net.Conn, error) { return a.askServer(ctx, c) }
	here := func() error { // still the same network and still wanted
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case a.NetID() != nid || outAddr(c.via.Addr) != addr:
			return errMoved
		case !a.AllowDirect() || !a.inUse():
			return errOff
		}
		return nil
	}
	var cl opener
	var r *vdcall.Ready
	var call *vdcall.Call
	if way == wayCall {
		call = &vdcall.Call{Host: host, Secret: c.key, Ask: ask, Log: a.callLog("boost")}
		cl = call
	} else {
		r = &vdcall.Ready{Host: host, Secret: c.key, Spares: boostSpares, Life: 25 * time.Minute, Log: a.callLog("boost"), NoListen: !a.mayListen(c), Ask: ask}
		r.Start()
		defer r.Stop()
		for end := time.Now().Add(boostFirst); r.Have() == 0; time.Sleep(boostTick) {
			if err := here(); err != nil {
				return false, err
			}
			if time.Now().After(end) || r.Fails.Load() >= 4 {
				return false, errors.New("the server cannot connect to us in this network")
			}
		}
		cl = &vdcall.Client{Secret: c.key, Back: r, Hang: 30 * time.Second, Log: a.callLog("boost")}
	}
	c.set(cl)
	defer c.set(nil)
	defer func() {
		a.Sel.SetBoost(false)
		b.on.Store(false)
	}()
	v := a.Sel.Variant(c.id)
	if v == nil {
		return false, errors.New("no such path")
	}
	fast := measure(ctx, c.id, v.Port, speedURL(BoostURL, boostSize), boostSize)
	if !fast.OK {
		return false, fmt.Errorf("the check failed: %s", fast.Err)
	}
	usual := PathResult{}
	if ids := a.Sel.Wave(nid, 1, a.notRU()); len(ids) > 0 {
		if u := a.Sel.Variant(ids[0]); u != nil {
			usual = measure(ctx, u.ID, u.Port, speedURL(BoostURL, boostSize), boostSize)
		}
	}
	if err := here(); err != nil {
		return false, err
	}
	a.tel.emit(front.Event{"ev": "boost_check", "way": way, "mbps": fast.Mbps, "ru_mbps": usual.Mbps, "ru_ok": usual.OK})
	if usual.OK && fast.Mbps < boostRatio*usual.Mbps {
		return false, fmt.Errorf("slower than via Russia (%.0f against %.0f Mbit/s)", fast.Mbps, usual.Mbps)
	}
	good()
	a.Sel.SetBoost(true)
	b.on.Store(true)
	b.trying.Store(false)
	Logf("boost (%s): on, straight to Italy (%.0f Mbit/s, via Russia %.0f)", way, fast.Mbps, usual.Mbps)
	t0 := time.Now()
	var rest callRest
	for {
		time.Sleep(boostTick)
		err := here()
		if call != nil && err == nil {
			if use, changed := rest.step(call.Slept(), a.Front.Down.Load(), time.Now()); changed {
				a.Sel.SetBoost(use)
			}
		}
		switch {
		case err != nil:
		case cl.Lost() > boostSilent:
			err = errors.New("the connection has died")
		case a.Sel.Cooling(nid, c.id):
			err = errors.New("connections through it fail")
		case r != nil && r.Fails.Load() >= 4 && r.Have() == 0:
			err = errors.New("the server cannot connect to us any more")
		}
		if err != nil {
			a.Sel.SetBoost(false) // new connections first, then the open ones
			b.on.Store(false)
			a.tel.emit(front.Event{"ev": "boost_off", "way": way, "age_s": int(time.Since(t0).Seconds())})
			return time.Since(t0) > time.Minute, fmt.Errorf("off after %s: %w", time.Since(t0).Round(time.Second), err)
		}
	}
}

// callRest: a call that nobody uses has ended. New connections then go the usual way, or every messenger's silent
// connection would start a call again; the next call begins when there is something to carry.
type callRest struct {
	resting bool
	since   time.Time // of the count
	had     int64
	calm    time.Time // the call has just been taken up again: Slept is still about the last one
}

const callWorth = 150 << 10 // in two seconds

func (r *callRest) step(slept bool, down int64, now time.Time) (use, changed bool) {
	if !r.resting {
		if !slept || now.Before(r.calm) {
			return true, false
		}
		r.resting, r.since, r.had = true, now, down
		return false, true
	}
	if down-r.had >= callWorth {
		r.resting, r.calm = false, now.Add(30*time.Second)
		return true, true
	}
	if now.Sub(r.since) > 2*time.Second {
		r.since, r.had = now, down
	}
	return false, false
}

// notRU: everything but the ordinary paths via Russia
func (a *App) notRU() map[string]bool {
	x := map[string]bool{}
	for _, v := range a.Sel.Variants() {
		if v.Via || v.Has("direct-foreign") {
			x[v.ID] = true
		}
	}
	return x
}

// askServer reaches the signalling service through the ordinary VPN; it is not open to anybody else
func (a *App) askServer(ctx context.Context, c *carrier) (net.Conn, error) {
	host, ps, _ := net.SplitHostPort(c.via.Addr)
	port, _ := strconv.Atoi(ps)
	err := errors.New("no working path")
	for _, id := range a.Sel.Wave(a.NetID(), 3, a.notRU()) {
		v := a.Sel.Variant(id)
		if v == nil {
			continue
		}
		var n net.Conn
		if n, err = front.Dial(ctx, v.Port, host, port); err == nil {
			return n, nil
		}
	}
	return nil, err
}

// mayListen: Windows asks the user, or silently refuses, when a program without a firewall rule listens. With
// administrator rights we add a rule for the server's address only; without them only the slow way is left, which
// needs no rule.
func (a *App) mayListen(c *carrier) bool {
	host, _, _ := net.SplitHostPort(c.via.Addr)
	err := sysbin.AllowFrom(host)
	if was := a.boost.needFW.Swap(err != nil); err != nil && !was {
		Logf("boost: without listening: %v", err)
	}
	return err == nil
}
