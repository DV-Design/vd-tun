package app

import (
	"context"
	"encoding/json"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"tunnelapp/internal/bundle"
	"tunnelapp/internal/front"
)

// awayRig: the guard rig (all paths dead or alive) plus "our server", a TCP port that can be opened and closed.
type awayRig struct {
	*guardRig
	addr string
	mu   sync.Mutex
	ln   net.Listener
}

func newAwayRig(t *testing.T, pathsDead bool) *awayRig {
	t.Helper()
	old := []time.Duration{awayWait, awayMax, awayTick, awayDial}
	awayTick, awayWait, awayDial = 20*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond
	r := &awayRig{guardRig: newGuardRig(t, false, pathsDead)}
	awayLocal = true
	r.addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(deadPort(t)))
	oldPort := awayPort
	_, awayPort, _ = net.SplitHostPort(r.addr)
	ctx, cancel := context.WithCancel(context.Background())
	r.a.ctx = ctx
	r.a.boost.kick = make(chan struct{}, 1)
	r.a.rep = newReportAgg()
	r.a.tel.on = func(ev front.Event) {
		if ok, _ := ev["ok"].(bool); ok || !r.a.Away() {
			r.a.rep.add(r.a.NetID(), ev)
		}
	}
	r.a.payload = &bundle.Payload{Variants: []bundle.Variant{{SingBox: json.RawMessage(`{"server":"127.0.0.1"}`)}}}
	t.Cleanup(func() {
		cancel()
		r.a.wg.Wait()
		r.server(t, false)
		awayLocal = false
		awayWait, awayMax, awayTick, awayDial, awayPort = old[0], old[1], old[2], old[3], oldPort
	})
	return r
}

func (r *awayRig) server(t *testing.T, up bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ln != nil {
		r.ln.Close()
		r.ln = nil
	}
	if up {
		ln, err := net.Listen("tcp", r.addr)
		if err != nil {
			t.Error(err)
			return
		}
		r.ln = ln
	}
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatal("never: " + what)
}

func (r *awayRig) losses() int {
	n := 0
	for _, v := range r.a.Sel.Snapshot("net1").Variants {
		n += v.Losses
	}
	return n
}

func fails(a *App) (n int) {
	a.rep.mu.Lock()
	defer a.rep.mu.Unlock()
	for _, x := range a.rep.rows {
		n += x.Fail + x.RaceFail
	}
	for _, x := range a.rep.connFail {
		n += x
	}
	return n
}

func TestSleepFailuresAreNotCounted(t *testing.T) {
	r := newAwayRig(t, true)
	for i := 0; i < 4; i++ { // a pause left over from before the sleep
		r.a.Sel.Failure("net1", "ru-a", 1)
	}
	before := r.losses()
	r.a.away.tick.Store(time.Now().Add(-time.Hour).UnixMilli()) // the last look was an hour ago
	r.a.onFrontEvent(front.Event{"ev": "race_fail", "v": "ru-a"})
	if !r.a.Away() {
		t.Fatal("waking up not noticed at the first failure")
	}
	r.a.Sel.Failure("net1", "ru-a", 1)
	r.a.onFrontEvent(front.Event{"ev": "conn_failed"})
	r.a.probeAll(r.a.ctx, true)
	if r.losses() != before || fails(r.a) != 0 {
		t.Fatalf("counted without a network: %d losses (were %d), %d in the summary", r.losses(), before, fails(r.a))
	}
	r.server(t, true)
	eventually(t, "back", func() bool { return !r.a.Away() })
	r.a.noticeSleep()
	if r.a.Away() {
		t.Fatal("away again without another sleep")
	}
}

func TestFreshAfterSleep(t *testing.T) {
	r := newAwayRig(t, false)
	for i := 0; i < 8; i++ {
		r.a.Sel.Failure("net1", "ru-a", 1)
	}
	r.server(t, true)
	r.a.goAway("test")
	eventually(t, "back", func() bool { return !r.a.Away() })
	for _, v := range r.a.Sel.Snapshot("net1").Variants {
		if v.ID == "ru-a" && (v.Cooling || v.Tier != 0) {
			t.Fatalf("still put aside after the network came back: %+v", v)
		}
	}
}

func TestConnectionWaitsForNetwork(t *testing.T) {
	r := newAwayRig(t, true)
	awayWait = 3 * time.Second
	r.a.goAway("test")
	time.AfterFunc(250*time.Millisecond, func() { r.server(t, true) })
	t0 := time.Now()
	if n := r.a.tries(6, 3); n != 6 || time.Since(t0) < 200*time.Millisecond || time.Since(t0) > 2*time.Second {
		t.Fatalf("%d tries after %v", n, time.Since(t0))
	}
	if n := r.a.tries(6, 3); n != 6 {
		t.Fatal("limited with a network")
	}
}

func TestNoNetworkOneWaveOnly(t *testing.T) {
	r := newAwayRig(t, true)
	r.a.goAway("test")
	if n := r.a.tries(6, 3); n != 3 {
		t.Fatalf("%d tries without a network", n)
	}
	r.a.away.mu.Lock()
	back := r.a.away.back
	r.a.away.mu.Unlock()
	r.a.onFrontEvent(front.Event{"ev": "race_win", "v": "ru-a"}) // we were wrong about the network
	select {
	case <-back: // the check that follows may find no server again: a new wait, not this one
	default:
		t.Fatal("a connection went through, but still waiting")
	}
}

func TestBlockedPathsAreStillCounted(t *testing.T) {
	r := newAwayRig(t, true)
	r.server(t, true) // there is internet, the server's port opens: the paths themselves do not work
	r.a.probeAll(r.a.ctx, true)
	r.a.onFrontEvent(front.Event{"ev": "conn_failed"})
	r.a.onFrontEvent(front.Event{"ev": "conn_failed"})
	time.Sleep(100 * time.Millisecond)
	if r.a.Away() || r.losses() == 0 || fails(r.a) < 3 {
		t.Fatalf("blocking taken for a missing network: away %v, %d losses, %d in the summary", r.a.Away(), r.losses(), fails(r.a))
	}
}

func TestNoInternetFoundByFailures(t *testing.T) {
	r := newAwayRig(t, true)
	awayMax = 300 * time.Millisecond
	r.a.probeAll(r.a.ctx, true) // no sleep, there is an address, but nothing answers
	if !r.a.Away() || r.losses() != 0 || fails(r.a) != 0 {
		t.Fatalf("away %v, %d losses, %d in the summary", r.a.Away(), r.losses(), fails(r.a))
	}
	// servers silent for too long although there is a network: blocked, count again
	eventually(t, "gave up waiting", func() bool { return !r.a.Away() })
	r.a.probeAll(r.a.ctx, true)
	if r.a.Away() || fails(r.a) == 0 {
		t.Fatal("silent servers are never counted")
	}
}
