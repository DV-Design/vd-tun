package app

// Away: the computer has just woken up, or there is no internet at all. Then nothing is known about the paths: failures say
// nothing against them, checks are pointless, and the connections of the apps wait a moment for the network instead of
// trying path after path.
//
// It begins when the clock has jumped (sleep), when we have no address on the way out, or when nothing goes through and
// none of our servers can be reached by plain TCP. It ends when a server answers, a connection of an app goes through,
// or after awayMax: servers that stay silent although there is a network are blocked, and that has to be counted.

import (
	"context"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"tunnelapp/internal/tun"
)

var (
	awayGap   = 10 * time.Second // the once-a-second look came so late: the computer slept
	awayTick  = 500 * time.Millisecond
	awayWait  = 6 * time.Second // an app's connection waits this long for the network
	awayMax   = 2 * time.Minute
	awayMute  = 10 * time.Minute // after awayMax: silent servers do not start it again for this long
	awayDial  = 3 * time.Second
	awayPort  = "443"
	awayLocal = false    // tests: our servers are on this computer
	awayFails = int32(2) // connections in a row that no path could carry
)

type away struct {
	on       atomic.Bool
	tick     atomic.Int64 // wall clock of the last look, unix ms
	fails    atomic.Int32
	checking atomic.Bool
	times    atomic.Int64 // how many times it has begun: a check that spans one says nothing
	mu       sync.Mutex
	back     chan struct{} // closed when it ends
	mute     time.Time
}

func (a *App) Away() bool { return a.away.on.Load() }

// noticeSleep: called every second and before a failure is counted: right after waking up failures may come before the
// next tick. The wall clock is compared: the other one stands still while a Mac sleeps.
func (a *App) noticeSleep() {
	last := a.away.tick.Load()
	if last != 0 && time.Now().UnixMilli()-last > awayGap.Milliseconds() {
		a.goAway("the computer slept")
	}
	if last != 0 {
		a.away.tick.Store(time.Now().UnixMilli())
	}
}

func (a *App) goAway(why string) {
	ctx := a.ctx
	if ctx == nil {
		return
	}
	a.away.mu.Lock()
	defer a.away.mu.Unlock()
	if a.away.on.Load() || ctx.Err() != nil { // Stop cancels under the same lock
		return
	}
	a.away.times.Add(1)
	a.Sel.Hold(true)
	a.away.back = make(chan struct{})
	a.away.on.Store(true)
	Logf("waiting for the network: %s", why)
	a.wg.Add(1)
	go func() { defer a.wg.Done(); a.awayLoop(ctx, a.away.back) }()
}

func (a *App) awayLoop(ctx context.Context, back chan struct{}) {
	t0 := time.Now()
	for {
		if a.online(ctx) {
			a.comeBack("a server answers")
			return
		}
		if time.Since(t0) > awayMax && outAddr(a.outProbe()) != "" {
			a.away.mu.Lock()
			a.away.mute = time.Now().Add(awayMute)
			a.away.mu.Unlock()
			a.comeBack("the servers stay silent")
			return
		}
		select {
		case <-ctx.Done():
			a.comeBack("stopped")
			return
		case <-back: // a connection has gone through
			return
		case <-time.After(awayTick):
		}
	}
}

func (a *App) comeBack(why string) {
	a.away.mu.Lock()
	if !a.away.on.Load() {
		a.away.mu.Unlock()
		return
	}
	a.Sel.Fresh(a.NetID())
	a.Sel.Hold(false)
	a.away.fails.Store(0)
	a.away.on.Store(false)
	close(a.away.back)
	a.away.mu.Unlock()
	Logf("the network is back: %s", why)
	if a.ctx.Err() == nil {
		a.renewCarriers()
		a.kickBoost()
		a.background(func() { a.probeAll(a.ctx, false) })
	}
}

// background runs f so that Stop waits for it; after Stop nothing starts.
func (a *App) background(f func()) {
	a.away.mu.Lock()
	defer a.away.mu.Unlock()
	if a.ctx == nil || a.ctx.Err() != nil {
		return
	}
	a.wg.Add(1)
	go func() { defer a.wg.Done(); f() }()
}

// online: one of our servers accepts a TCP connection. Nothing is sent. Their addresses never go into the tunnel.
func (a *App) online(ctx context.Context) bool {
	if outAddr(a.outProbe()) == "" {
		return false
	}
	a.mu.Lock()
	vs := a.payload.Variants
	a.mu.Unlock()
	ips := slices.DeleteFunc(tun.ServerIPs(vs), func(s string) bool { // our own carriers listen here: they say nothing
		ip := net.ParseIP(s)
		return ip != nil && ip.IsLoopback() && !awayLocal
	})
	if len(ips) == 0 {
		return true // nobody to ask
	}
	ctx, cancel := context.WithTimeout(ctx, awayDial)
	defer cancel()
	ch := make(chan bool, len(ips))
	for _, ip := range ips {
		go func(ip string) {
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(ip, awayPort))
			if err == nil {
				c.Close()
			}
			ch <- err == nil
		}(ip)
	}
	for range ips {
		if <-ch {
			return true
		}
	}
	return false
}

// suspect: nothing goes through. Is it the network? Looks at most once at a time; true = yes, we are away now.
func (a *App) suspect(ctx context.Context) bool {
	if a.Away() {
		return true
	}
	a.away.mu.Lock()
	muted := time.Now().Before(a.away.mute)
	a.away.mu.Unlock()
	if muted || !a.away.checking.CompareAndSwap(false, true) {
		return false
	}
	defer a.away.checking.Store(false)
	if a.online(ctx) {
		return false
	}
	a.goAway("no server can be reached")
	return a.Away()
}

// tries: how many paths a connection of an app may try. While away it waits for the network first; if that does not come,
// one wave: should we be wrong about the network, the connection still has its chance, and a win ends the waiting.
func (a *App) tries(most, wave int) int {
	if !a.Away() {
		return most
	}
	a.away.mu.Lock()
	back := a.away.back
	a.away.mu.Unlock()
	select {
	case <-back:
		return most
	case <-time.After(awayWait):
		return min(wave, most)
	}
}
