package app

// The direct guard: when the user allowed direct paths to the foreign exit and they stop working, switch to the
// Russian entry by itself, and come back when they work again.
//
// It reacts to trouble seen in real traffic only, never to silence: a freeze (data stopped in the middle of a TLS
// record; a computer that slept does not count, see front.SleepGap) or connections that fail to open. Idle
// connections, an idle computer and background probes never trigger it. A freeze switches at once (the usual DPI
// pattern; the user is waiting), failures start a check first. The check downloads 200 KB through two direct
// paths and through the best path via Russia: direct paths are marked broken only if they fail while the Russian
// entry works; if nothing works it is the network, not the direct paths. Marked paths are still used as a last
// resort, and are checked again every 30 minutes.

import (
	"context"
	"sync"
	"time"

	"tunnelapp/internal/front"
	"tunnelapp/internal/selector"
)

var (
	GuardURL             = "https://speed.cloudflare.com/__down?bytes=200000"
	guardSize      int64 = 200000
	guardHold            = 30 * time.Minute // confirmed broken: check again after this
	guardShort           = 5 * time.Minute  // after a freeze before the check confirms it, or when nothing worked
	guardFailN           = 2                // failed connections on direct paths...
	guardFailWin         = time.Minute      // ...within this time start a check
	guardGap             = 30 * time.Second // at most one failure-started check per this time
	guardTick            = 30 * time.Second
	guardFirst           = 3 * time.Second
	guardUnchecked       = 2 * time.Minute // a network not checked yet where nothing worked: look again after this
)

func (a *App) guardLast() time.Time {
	a.guard.mu.Lock()
	defer a.guard.mu.Unlock()
	return a.guard.lastCheck
}

type directGuard struct {
	mu        sync.Mutex
	checking  bool
	fails     []time.Time
	lastCheck time.Time
}

// onFrontEvent: telemetry, and the guard's view of real traffic.
func (a *App) onFrontEvent(ev front.Event) {
	kind, _ := ev["ev"].(string)
	switch kind {
	case "race_win":
		a.away.fails.Store(0)
		if a.Away() {
			a.comeBack("a connection went through")
		}
	case "race_fail", "conn_failed", "freeze":
		a.noticeSleep()
	}
	a.tel.emit(ev)
	if kind == "conn_failed" && a.away.fails.Add(1) >= awayFails {
		a.background(func() { a.suspect(a.ctx) })
	}
	if kind != "freeze" && kind != "race_fail" || a.Away() {
		return
	}
	vid, _ := ev["v"].(string)
	if v := a.Sel.Variant(vid); v == nil || !v.Has("direct-foreign") || !a.AllowDirect() {
		return
	}
	nid := a.NetID()
	if down, _, _, _ := a.Sel.DirectDown(nid); down {
		return
	}
	g := &a.guard
	g.mu.Lock()
	start, why := false, ""
	now := time.Now()
	if kind == "freeze" {
		a.Sel.SetDirectDown(nid, now.Add(guardShort), "froze")
		Logf("direct path %s froze: switched to the Russian entry, checking direct paths", vid)
		start, why = true, "froze"
	} else {
		keep := g.fails[:0]
		for _, t := range g.fails {
			if now.Sub(t) < guardFailWin {
				keep = append(keep, t)
			}
		}
		g.fails = append(keep, now)
		if len(g.fails) >= guardFailN && now.Sub(g.lastCheck) >= guardGap {
			start, why = true, "failing"
			g.fails = nil
		}
	}
	if start && g.checking {
		start = false
	}
	if start {
		g.checking, g.lastCheck = true, now
	}
	g.mu.Unlock()
	if start {
		go a.checkDirect(nid, why)
	}
}

// GuardChecking: a check of the direct paths is running.
func (a *App) GuardChecking() bool {
	a.guard.mu.Lock()
	defer a.guard.mu.Unlock()
	return a.guard.checking
}

// kickDirectCheck: check now if direct paths are marked broken or not checked yet in this network (the user just
// allowed them).
func (a *App) kickDirectCheck() {
	nid := a.NetID()
	if !a.AllowDirect() || !a.hasDirect() {
		return
	}
	if down, _, _, _ := a.Sel.DirectDown(nid); down {
		a.startCheck(nid, "recheck")
	} else if !a.Sel.DirectChecked(nid) {
		a.startCheck(nid, "new network")
	}
}

func (a *App) hasDirect() bool {
	for _, v := range a.Sel.Variants() {
		if v.Has("direct-foreign") && v.Port != 0 {
			return true
		}
	}
	return false
}

// DirectState for the screens: off (the user's switch), none (no direct paths in the profile), checking, ok
// (direct paths work here and are used), down (they do not work in this network: traffic goes via Russia).
func (a *App) DirectState() string {
	switch {
	case !a.AllowDirect():
		return "off"
	case !a.hasDirect():
		return "none"
	case a.GuardChecking():
		return "checking"
	}
	nid := a.NetID()
	if down, _, _, why := a.Sel.DirectDown(nid); down {
		if why == "network" {
			return "checking" // nothing worked at the last look: not the direct paths' fault so far
		}
		return "down"
	}
	if a.Sel.DirectChecked(nid) {
		return "ok"
	}
	return "checking"
}

func (a *App) startCheck(nid, why string) {
	if a.Away() {
		return
	}
	g := &a.guard
	g.mu.Lock()
	if g.checking {
		g.mu.Unlock()
		return
	}
	g.checking, g.lastCheck = true, time.Now()
	g.mu.Unlock()
	go a.checkDirect(nid, why)
}

// guardLoop: when the time comes, check marked direct paths again.
func (a *App) guardLoop(ctx context.Context) {
	t := time.NewTicker(guardTick)
	defer t.Stop()
	first := time.After(guardFirst) // the cores have had a moment to start
	for {
		select {
		case <-ctx.Done():
			return
		case <-first:
		case <-t.C:
		}
		nid := a.NetID()
		if !a.AllowDirect() || !a.hasDirect() || a.Away() {
			continue
		}
		if down, _, recheck, _ := a.Sel.DirectDown(nid); down {
			if time.Now().After(recheck) {
				a.startCheck(nid, "recheck")
			}
		} else if !a.Sel.DirectChecked(nid) && time.Since(a.guardLast()) >= guardUnchecked {
			a.startCheck(nid, "new network") // direct paths stay last until this finds them working
		} else if _, rated := a.Sel.DirectFast(nid); !rated && time.Since(a.guardLast()) >= guardUnchecked {
			a.startCheck(nid, "speed") // known from before 0.4.0: compare the speed once
		}
	}
}

// checkDirect measures two direct paths and the best path via Russia, and marks or clears the direct paths.
func (a *App) checkDirect(nid, why string) {
	defer func() {
		a.guard.mu.Lock()
		a.guard.checking = false
		a.guard.mu.Unlock()
	}()
	ctx := a.ctx
	if ctx == nil || ctx.Err() != nil {
		return
	}
	var direct []selector.Variant
	exclude := a.notRU()
	for _, v := range a.Sel.Variants() {
		if v.Has("direct-foreign") {
			exclude[v.ID] = true
			if v.Port != 0 && len(direct) < 2 {
				direct = append(direct, v)
			}
		}
	}
	if len(direct) == 0 {
		return
	}
	type out struct {
		ru bool
		r  PathResult
	}
	ch := make(chan out, 3)
	n := 0
	for _, v := range direct {
		n++
		go func(v selector.Variant) {
			ch <- out{false, measure(ctx, v.ID, v.Port, speedURL(GuardURL, guardSize), guardSize)}
		}(v)
	}
	if ru := a.Sel.Wave(nid, 1, exclude); len(ru) > 0 {
		if v := a.Sel.Variant(ru[0]); v != nil {
			n++
			go func() { ch <- out{true, measure(ctx, v.ID, v.Port, speedURL(GuardURL, guardSize), guardSize)} }()
		}
	}
	directOK, ruOK, froze := false, false, false
	var directMbps, ruMbps float64
	for i := 0; i < n; i++ {
		o := <-ch
		if o.ru {
			ruOK, ruMbps = o.r.OK, o.r.Mbps
		} else {
			if o.r.OK {
				directOK, directMbps = true, max(directMbps, o.r.Mbps)
			}
			froze = froze || o.r.Froze
		}
	}
	if ctx.Err() != nil || a.NetID() != nid || a.Away() { // stopped, no network, or another network now: the result is not about it
		return
	}
	down, _, _, _ := a.Sel.DirectDown(nid)
	now := time.Now()
	switch {
	case directOK:
		a.Sel.ClearDirectDown(nid)
		a.Sel.SetDirectFast(nid, !ruOK || directMbps >= boostRatio*ruMbps)
		if down {
			Logf("direct check (%s): direct paths work in this network", why)
		}
	case ruOK:
		reason := "unreachable"
		if froze {
			reason = "froze"
		}
		a.Sel.SetDirectDown(nid, now.Add(guardHold), reason)
		Logf("direct check (%s): direct paths do not work here (%s) while the Russian entry does: using it; "+
			"next check at %s", why, reason, now.Add(guardHold).Format("15:04"))
	default:
		if down { // nothing works: the network; look again soon, keep the direct paths last meanwhile
			a.Sel.SetDirectDown(nid, now.Add(guardShort), "network")
		}
		Logf("direct check (%s): no path works right now (network trouble?)", why)
	}
	a.tel.emit(front.Event{"ev": "direct_check", "why": why, "direct_ok": directOK, "ru_ok": ruOK, "froze": froze})
}

// applyTestToGuard: a finished manual test also says whether direct paths work here.
func (a *App) applyTestToGuard(r *DirectReport) {
	ruOK := r.RU != nil && r.RU.OK
	switch r.Verdict {
	case DirectWorks, DirectSlower:
		a.Sel.ClearDirectDown(r.Network)
	case DirectBlocked, DirectUnreachable:
		if ruOK {
			a.Sel.SetDirectDown(r.Network, time.Now().Add(guardHold), r.Verdict)
		}
	}
}
