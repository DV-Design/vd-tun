package app

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"tunnelapp/internal/bundle"
	"tunnelapp/internal/front"
	"tunnelapp/internal/selector"
)

type guardRig struct {
	a        *App
	freezeIT atomic.Int64 // >0: the direct paths freeze after that many bytes
}

func deadPort(t *testing.T) int {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	p := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return p
}

// newGuardRig: an app with two direct paths and one path via Russia, all as local SOCKS servers in front of a
// local file server; allDead: no path works (the network is down).
func newGuardRig(t *testing.T, directFreezes, allDead bool) *guardRig {
	t.Helper()
	directStall = 700 * time.Millisecond
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "200000")
		w.Write(make([]byte, 200000))
	}))
	t.Cleanup(srv.Close)
	GuardURL = srv.URL
	g := &guardRig{}
	if directFreezes {
		g.freezeIT.Store(14 << 10)
	}
	itPort, ruPort := socksLimit(t, &g.freezeIT), socks5(t)
	if allDead {
		itPort, ruPort = deadPort(t), deadPort(t)
	}
	vs := []*selector.Variant{
		{ID: "it-a", Tags: []string{"direct-foreign"}, Port: itPort},
		{ID: "it-b", Tags: []string{"direct-foreign"}, Port: itPort},
		{ID: "ru-a", Tags: []string{"ru-entry"}, Port: ruPort},
	}
	p := selector.DefaultPolicy()
	p.AllowDirect = true
	dir := t.TempDir()
	a := &App{dir: dir, ctx: context.Background(), payload: &bundle.Payload{}, tel: &telemetry{path: filepath.Join(dir, "t.jsonl")}}
	a.Sel = selector.New(vs, p, filepath.Join(dir, "s.json"))
	a.nid.Store("net1")
	a.label.Store("test")
	g.a = a
	return g
}

func (g *guardRig) waitCheck(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		g.a.guard.mu.Lock()
		c := g.a.guard.checking
		g.a.guard.mu.Unlock()
		if !c {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("check did not finish")
}

func down(a *App) (bool, string, time.Duration) {
	d, _, re, why := a.Sel.DirectDown("net1")
	return d, why, time.Until(re)
}

func TestGuardFreezeSwitchesAndCheckConfirms(t *testing.T) {
	g := newGuardRig(t, true, false)
	g.a.onFrontEvent(front.Event{"ev": "freeze", "v": "it-a"})
	if d, _, _ := down(g.a); !d { // at once: the user is waiting
		t.Fatal("not switched at the freeze")
	}
	if w := g.a.Sel.Wave("net1", 1, nil); w[0] != "ru-a" {
		t.Fatalf("still racing direct first: %v", w)
	}
	g.waitCheck(t)
	d, why, re := down(g.a)
	if !d || why != "froze" || re < 20*time.Minute {
		t.Fatalf("not confirmed: %v %q %v", d, why, re)
	}
}

func TestGuardFalseAlarmUndone(t *testing.T) {
	g := newGuardRig(t, false, false) // direct paths are fine: the freeze was a one-off
	g.a.onFrontEvent(front.Event{"ev": "freeze", "v": "it-b"})
	g.waitCheck(t)
	if d, _, _ := down(g.a); d {
		t.Fatal("direct paths stayed off after a check that found them working")
	}
}

func TestGuardNetworkDownIsNotBlamedOnDirect(t *testing.T) {
	g := newGuardRig(t, false, true)
	// failures without a freeze: nothing works at all, so direct paths are not marked
	g.a.onFrontEvent(front.Event{"ev": "race_fail", "v": "it-a"})
	g.a.onFrontEvent(front.Event{"ev": "race_fail", "v": "it-b"})
	g.waitCheck(t)
	if d, _, _ := down(g.a); d {
		t.Fatal("marked broken although the Russian entry failed too")
	}
	// a freeze in a dead network: the short mark stays, to be checked again soon, not for half an hour
	g.a.onFrontEvent(front.Event{"ev": "freeze", "v": "it-a"})
	g.waitCheck(t)
	if d, why, re := down(g.a); !d || why != "network" || re > 6*time.Minute {
		t.Fatalf("dead network after a freeze: %v %q %v", d, why, re)
	}
}

func TestGuardIgnoresIdleAndOtherSignals(t *testing.T) {
	g := newGuardRig(t, true, false)
	// silence: nothing happens (no timers act on idleness)
	time.Sleep(300 * time.Millisecond)
	// trouble on the Russian path, a probe, one failed direct connection: no switch, no check
	g.a.onFrontEvent(front.Event{"ev": "freeze", "v": "ru-a"})
	g.a.onFrontEvent(front.Event{"ev": "race_fail", "v": "ru-a"})
	g.a.onFrontEvent(front.Event{"ev": "probe", "v": "it-a", "ok": false})
	g.a.onFrontEvent(front.Event{"ev": "race_fail", "v": "it-a"})
	g.a.guard.mu.Lock()
	checking := g.a.guard.checking
	g.a.guard.mu.Unlock()
	if d, _, _ := down(g.a); d || checking {
		t.Fatalf("reacted: down %v, checking %v", d, checking)
	}
	// direct paths not allowed by the user: their troubles are not ours to handle
	p := g.a.Sel.P()
	p.AllowDirect = false
	g.a.Sel.SetPolicy(p)
	g.a.onFrontEvent(front.Event{"ev": "freeze", "v": "it-a"})
	if d, _, _ := down(g.a); d {
		t.Fatal("acted with direct paths off")
	}
}

func TestGuardTwoFailuresStartCheck(t *testing.T) {
	g := newGuardRig(t, true, false)
	g.a.onFrontEvent(front.Event{"ev": "race_fail", "v": "it-a"})
	g.a.onFrontEvent(front.Event{"ev": "race_fail", "v": "it-b"})
	g.waitCheck(t)
	if d, why, _ := down(g.a); !d || why != "froze" {
		t.Fatalf("after failures and a check: %v %q", d, why)
	}
}

func TestGuardComesBackWhenDirectWorksAgain(t *testing.T) {
	g := newGuardRig(t, true, false)
	g.a.onFrontEvent(front.Event{"ev": "freeze", "v": "it-a"})
	g.waitCheck(t)
	if d, _, _ := down(g.a); !d {
		t.Fatal("not down")
	}
	g.freezeIT.Store(0)                                                  // the block is gone
	g.a.Sel.SetDirectDown("net1", time.Now().Add(-time.Second), "froze") // the time to look again has come
	guardTick = 100 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.a.guardLoop(ctx)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if d, _, _ := down(g.a); !d {
			if w := g.a.Sel.Wave("net1", 3, nil); len(w) != 3 {
				t.Fatalf("wave after recovery: %v", w)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("direct paths not back after they started working")
}

// Auto mode in a network not checked yet: direct paths wait for a check; it lets them in where they work and keeps
// them last where they freeze. Off: never checked, never used.
func TestAutoDirectChecksNewNetwork(t *testing.T) {
	g := newGuardRig(t, false, false)
	if st := g.a.DirectState(); st != "checking" {
		t.Fatalf("new network: %q", st)
	}
	if w := g.a.Sel.Wave("net1", 1, nil); w[0] != "ru-a" {
		t.Fatalf("unchecked direct path used first: %v", w)
	}
	g.a.kickDirectCheck()
	g.waitCheck(t)
	if st := g.a.DirectState(); st != "ok" {
		t.Fatalf("working direct paths: %q", st)
	}
	seen := false
	for i := 0; i < 30 && !seen; i++ {
		seen = g.a.Sel.Wave("net1", 1, nil)[0] != "ru-a"
	}
	if !seen {
		t.Fatal("checked direct paths never chosen first")
	}

	g2 := newGuardRig(t, true, false)
	g2.a.kickDirectCheck()
	g2.waitCheck(t)
	if st := g2.a.DirectState(); st != "down" {
		t.Fatalf("freezing direct paths: %q", st)
	}

	g3 := newGuardRig(t, false, false)
	p := g3.a.Sel.P()
	p.AllowDirect = false
	g3.a.Sel.SetPolicy(p)
	g3.a.kickDirectCheck()
	if g3.a.GuardChecking() || g3.a.DirectState() != "off" {
		t.Fatal("switched off: still checking direct paths")
	}
	for i := 0; i < 30; i++ {
		if w := g3.a.Sel.Wave("net1", 3, nil); len(w) != 1 || w[0] != "ru-a" {
			t.Fatalf("switched off: %v", w)
		}
	}
}
