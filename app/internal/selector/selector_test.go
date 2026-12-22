package selector

import (
	"math"
	"path/filepath"
	"testing"
	"time"
)

func vs() []*Variant {
	return []*Variant{
		{ID: "ru-a", Tags: []string{"ru-entry"}, Port: 1},
		{ID: "ru-b", Tags: []string{"ru-entry"}, Port: 2},
		{ID: "it-a", Tags: []string{"direct-foreign"}, Port: 3},
		{ID: "it-b", Tags: []string{"direct-foreign"}, Port: 4},
		{ID: "noport", Tags: []string{"ru-entry"}, Port: 0},
	}
}

func newSel(t *testing.T, allowDirect bool) *Selector {
	p := DefaultPolicy()
	p.AllowDirect = allowDirect
	return New(vs(), p, filepath.Join(t.TempDir(), "state.json"))
}

func in(list []string, id string) bool {
	for _, x := range list {
		if x == id {
			return true
		}
	}
	return false
}

func TestDirectOffByDefault(t *testing.T) {
	s := newSel(t, false)
	for i := 0; i < 50; i++ {
		w := s.Wave("n", 10, nil)
		if in(w, "it-a") || in(w, "it-b") || in(w, "noport") {
			t.Fatalf("wave %v has a direct or portless variant", w)
		}
	}
	for _, v := range s.NeedsProbe("n", true) {
		if v.Has("direct-foreign") {
			t.Fatal("direct variant probed while not allowed")
		}
	}
	s2 := newSel(t, true)
	for i := 0; i < 50; i++ { // allowed, but not checked in this network yet: not a first choice
		if w := s2.Wave("n", 1, nil); in(w, "it-a") || in(w, "it-b") {
			t.Fatalf("unchecked direct variant first: %v", w)
		}
	}
	if s2.DirectChecked("n") {
		t.Fatal("checked before any check")
	}
	s2.ClearDirectDown("n") // a check found them working
	if !s2.DirectChecked("n") || s2.DirectChecked("other") {
		t.Fatal("check result not kept per network")
	}
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		for _, id := range s2.Wave("n", 10, nil) {
			seen[id] = true
		}
	}
	if !seen["it-a"] {
		t.Fatal("allowed direct variant never offered")
	}
}

func TestCooldownAfterThreeFailures(t *testing.T) {
	s := newSel(t, false)
	for i := 0; i < 3; i++ {
		s.Failure("n", "ru-a", 1)
	}
	for i := 0; i < 20; i++ {
		if w := s.Wave("n", 3, nil); in(w, "ru-a") {
			t.Fatalf("cooling variant raced with healthy ones: %v", w)
		}
	}
	// a success resets the run of failures
	s.Success("n", "ru-a", 100*time.Millisecond)
	if s.arm("n", "ru-a").FailsRow != 0 {
		t.Fatal("success did not reset fails in a row")
	}
}

func TestExhaustedAndExclude(t *testing.T) {
	s := newSel(t, false)
	if s.Exhausted("n") {
		t.Fatal("fresh network exhausted")
	}
	for i := 0; i < 3; i++ {
		s.Failure("n", "ru-a", 1)
		s.Failure("n", "ru-b", 1)
	}
	if !s.Exhausted("n") {
		t.Fatal("all allowed variants cooling but not exhausted")
	}
	// the last tier is still offered (better than nothing), but never twice in one connection
	w := s.Wave("n", 3, map[string]bool{"ru-a": true})
	if in(w, "ru-a") || !in(w, "ru-b") {
		t.Fatalf("exclude/last tier: %v", w)
	}
}

func TestThresholdNetworkDemotesDirect(t *testing.T) {
	s := newSel(t, true)
	s.Freeze("n", "it-a", 16000, 9, 3*time.Second)
	if s.Snapshot("n").Threshold {
		t.Fatal("one freeze flagged the network")
	}
	s.Freeze("n", "it-b", 16000, 9, 3*time.Second)
	if !s.Snapshot("n").Threshold {
		t.Fatal("two direct freezes did not flag the network")
	}
	for i := 0; i < 30; i++ {
		w := s.Wave("n", 3, nil)
		if in(w, "it-a") || in(w, "it-b") {
			t.Fatalf("demoted direct variant raced with healthy RU ones: %v", w)
		}
	}
	// another network is not affected
	if s.Snapshot("other").Threshold {
		t.Fatal("flag leaked to another network")
	}
}

func TestFrozeTwiceDemoted(t *testing.T) {
	s := newSel(t, false)
	s.Freeze("n", "ru-a", 1, 1, time.Second)
	s.Success("n", "ru-a", time.Millisecond) // even if it then works, two freezes demote it
	s.Freeze("n", "ru-a", 1, 1, time.Second)
	for i := 0; i < 20; i++ {
		if w := s.Wave("n", 1, nil); in(w, "ru-a") {
			t.Fatal("variant that froze twice still in the top tier")
		}
	}
}

func TestLearningPrefersReliable(t *testing.T) {
	s := newSel(t, false)
	for i := 0; i < 30; i++ {
		s.Success("n", "ru-b", 50*time.Millisecond)
		s.Failure("n", "ru-a", 0.5)
		s.Success("n", "ru-a", 50*time.Millisecond) // keep ru-a out of cooldown, but 50% bad
	}
	first := map[string]int{}
	for i := 0; i < 200; i++ {
		first[s.Wave("n", 1, nil)[0]]++
	}
	if first["ru-b"] < 150 {
		t.Fatalf("reliable variant first only %d/200 times", first["ru-b"])
	}
}

func TestPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := New(vs(), DefaultPolicy(), path)
	s.Touch("home", "HomeWiFi")
	s.Success("home", "ru-a", 80*time.Millisecond)
	s.Freeze("home", "ru-b", 100, 2, time.Second)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	s2 := New(vs(), DefaultPolicy(), path)
	if !s2.Touch("home", "") {
		t.Fatal("network forgotten after restart")
	}
	sn := s2.Snapshot("home")
	if sn.Label != "HomeWiFi" || len(sn.Freezes) != 1 {
		t.Fatalf("snapshot after reload: %+v", sn)
	}
	if s2.arm("home", "ru-a").Wins != 1 {
		t.Fatal("wins lost")
	}
}

func TestDecayTowardPrior(t *testing.T) {
	p := DefaultPolicy()
	p.HalfLife = time.Minute
	s := New(vs(), p, filepath.Join(t.TempDir(), "s.json"))
	for i := 0; i < 20; i++ {
		s.Failure("n", "ru-a", 1)
	}
	a := s.arm("n", "ru-a")
	a.T -= 600 // ten half-lives ago
	a = s.arm("n", "ru-a")
	if math.Abs(a.B-1) > 0.1 {
		t.Fatalf("old failures did not fade: B=%.2f", a.B)
	}
}

func TestSnapshotNeverNull(t *testing.T) {
	sn := newSel(t, false).Snapshot("n")
	if sn.Freezes == nil || sn.Variants == nil {
		t.Fatal("nil slices would become JSON null")
	}
}

func TestPolicyApplyAndClamp(t *testing.T) {
	p := DefaultPolicy()
	p.Apply(map[string]interface{}{"race_k": 2.0, "stall_s": 6.0, "stagger_ms": 100.0, "allow_direct": true})
	if p.RaceK != 2 || p.Stall != 6*time.Second || p.Stagger != 100*time.Millisecond {
		t.Fatalf("apply: %+v", p)
	}
	if p.AllowDirect {
		t.Fatal("bundle switched on direct paths")
	}
	p.Apply(map[string]interface{}{"race_k": 0.0, "stall_s": 0.0, "max_attempts": 1e9, "freeze_penalty": math.NaN(),
		"probe_every_s": -5.0})
	p.Clamp()
	if p.RaceK != 1 || p.Stall != time.Second || p.MaxAttempts != 32 || p.FreezePenalty != 0.25 ||
		p.ProbeEvery != 15*time.Second {
		t.Fatalf("clamp: %+v", p)
	}
}

func TestBetaSampleRange(t *testing.T) {
	for _, ab := range [][2]float64{{0.05, 0.05}, {1, 1}, {50, 2}, {2, 50}} {
		for i := 0; i < 200; i++ {
			x := betaSample(ab[0], ab[1])
			if !(x >= 0 && x <= 1) {
				t.Fatalf("beta(%v) = %v", ab, x)
			}
		}
	}
}

func TestDirectDownSendsDirectPathsLast(t *testing.T) {
	vs := []*Variant{{ID: "it", Tags: []string{"direct-foreign"}, Port: 1}, {ID: "ru", Tags: []string{"ru-entry"}, Port: 2}}
	p := DefaultPolicy()
	p.AllowDirect = true
	s := New(vs, p, filepath.Join(t.TempDir(), "s.json"))
	for i := 0; i < 20; i++ { // the direct path has been the better one
		s.Success("n", "it", 50*time.Millisecond)
	}
	s.SetDirectDown("n", time.Now().Add(time.Hour), "froze")
	for i := 0; i < 50; i++ {
		if w := s.Wave("n", 1, nil); len(w) != 1 || w[0] != "ru" {
			t.Fatalf("direct down: wave %v", w)
		}
	}
	// only as a last resort
	if w := s.Wave("n", 1, map[string]bool{"ru": true}); len(w) != 1 || w[0] != "it" {
		t.Fatalf("last resort: %v", w)
	}
	// other networks are not affected; the mark survives a restart
	if down, _, _, _ := s.DirectDown("other"); down {
		t.Fatal("other network marked")
	}
	s.Save()
	s2 := New(vs, p, s.path)
	if down, _, _, why := s2.DirectDown("n"); !down || why != "froze" {
		t.Fatal("mark lost on restart")
	}
	s2.ClearDirectDown("n")
	if w := s2.Wave("n", 1, nil); w[0] != "it" {
		t.Fatalf("cleared: %v", w)
	}
}

func TestTimingShorterWhereFlowsFreeze(t *testing.T) {
	vs := []*Variant{{ID: "a", Tags: []string{"ru-entry"}, Port: 1}, {ID: "b", Tags: []string{"ru-entry"}, Port: 2}}
	p := DefaultPolicy()
	s := New(vs, p, filepath.Join(t.TempDir(), "s.json"))
	if st, fr := s.Timing("n", true); st != p.Stall || fr != p.FirstReply {
		t.Fatalf("calm network: %v %v", st, fr)
	}
	s.Freeze("n", "a", 12000, 3, time.Second)
	s.Freeze("n", "b", 11000, 3, time.Second) // two paths, no burst on either
	if st, fr := s.Timing("n", true); st != p.StallFast || fr != p.FirstReplyFast {
		t.Fatalf("network with freezes, TLS: %v %v", st, fr)
	}
	if st, fr := s.Timing("n", false); st != p.StallFast || fr != p.FirstReply {
		t.Fatalf("network with freezes, not TLS (server may think long): %v %v", st, fr)
	}
	if st, _ := s.Timing("other", true); st != p.Stall {
		t.Fatal("another network affected")
	}
	if s.Freeze("n", "a", 9000, 2, time.Second) != true { // second on "a" within the window
		t.Fatal("burst not reported")
	}
	if w := s.Wave("n", 1, nil); w[0] != "b" {
		t.Fatalf("burst path not put aside: %v", w)
	}
}

// the boost: used only when switched on, then first; gone the moment it is switched off
func TestBoostLeads(t *testing.T) {
	p := DefaultPolicy()
	p.AllowDirect = true
	s := New(append(vs(), &Variant{ID: "boost", Tags: []string{"boost"}, Port: 5, Via: true},
		&Variant{ID: "call", Tags: []string{"ru-entry", "reserve"}, Port: 6, Via: true}), p, filepath.Join(t.TempDir(), "state.json"))
	for i := 0; i < 50; i++ {
		if w := s.Wave("n", 10, nil); in(w, "boost") || in(w, "call") {
			t.Fatalf("wave %v", w)
		}
	}
	s.SetBoost(true)
	for i := 0; i < 50; i++ {
		if w := s.Wave("n", 3, nil); w[0] != "boost" || len(w) != 3 || !s.Leads("n", w[0]) {
			t.Fatalf("wave %v", w)
		}
	}
	for _, v := range s.NeedsProbe("n", true) {
		if v.Via {
			t.Fatal("a carrier is probed")
		}
	}
	for i := 0; i < 3; i++ {
		s.Failure("n", "boost", 1)
	}
	if !s.Cooling("n", "boost") || in(s.Wave("n", 3, nil), "boost") {
		t.Fatal("a failing boost is still used")
	}
	s.SetBoost(false)
	s.SetBoost(true)
	if s.Wave("n", 3, nil)[0] != "boost" {
		t.Fatal("a new connection pays for the old one")
	}
	p.AllowDirect = false
	s.SetPolicy(p)
	if in(s.Wave("n", 10, nil), "boost") {
		t.Fatal("used although direct paths are off")
	}
}

// the reserve goes before paths that keep failing
func TestReserve(t *testing.T) {
	s := New([]*Variant{{ID: "ru-a", Tags: []string{"ru-entry"}, Port: 1}, {ID: "call", Tags: []string{"reserve"}, Port: 2, Via: true}},
		DefaultPolicy(), filepath.Join(t.TempDir(), "state.json"))
	if w := s.Wave("n", 3, nil); len(w) != 1 || w[0] != "ru-a" {
		t.Fatalf("wave %v", w)
	}
	if w := s.Wave("n", 3, map[string]bool{"ru-a": true}); len(w) != 1 || w[0] != "call" {
		t.Fatalf("second wave %v", w)
	}
	for i := 0; i < 3; i++ {
		s.Failure("n", "ru-a", 1)
	}
	if w := s.Wave("n", 3, nil); w[0] != "call" {
		t.Fatalf("wave %v", w)
	}
	if !s.Exhausted("n") {
		t.Fatal("the reserve hides that the usual paths fail")
	}
}

// 0.4.6: the storage path comes right after the usual ones, before the other reserves, and is checked rarely.
func TestSecond(t *testing.T) {
	s := New([]*Variant{{ID: "ru-a", Port: 1}, {ID: "ru-b", Port: 2}, {ID: "call", Tags: []string{"reserve"}, Port: 3, Via: true, Prior: [2]float64{9, 1}},
		{ID: "polka", Tags: []string{"reserve"}, Port: 4, Via: true, Second: true, Prior: [2]float64{1, 9}}}, DefaultPolicy(), filepath.Join(t.TempDir(), "state.json"))
	for i := 0; i < 200; i++ {
		if w := s.Wave("n", 4, nil); in(w, "polka") || in(w, "call") {
			t.Fatalf("a reserve in the first wave: %v", w)
		}
		if w := s.Wave("n", 2, map[string]bool{"ru-a": true, "ru-b": true}); len(w) != 2 || w[0] != "polka" {
			t.Fatalf("reserves in the wrong order: %v", w)
		}
	}
	if s.Second("n", nil) != "polka" || s.Second("n", map[string]bool{"polka": true}) != "" {
		t.Fatal("Second")
	}
	has := func(nid string, force bool) bool {
		for _, v := range s.NeedsProbe(nid, force) {
			if v.ID == "call" {
				t.Fatal("a probe would start a call")
			}
			if v.ID == "polka" {
				return true
			}
		}
		return false
	}
	if !has("n", true) || has("n", true) || has("n", false) {
		t.Fatal("one check at the start, then a pause")
	}
	if !has("m", true) {
		t.Fatal("another network is checked on its own")
	}
	s.checked["n polka"] -= 11 * 60
	if has("n", false) || !has("n", true) {
		t.Fatal("after 11 minutes only a forced check")
	}
	s.checked["n polka"] -= 61 * 60
	s.Success("n", "polka", time.Second)
	if has("n", false) {
		t.Fatal("it has just worked: no check needed")
	}
	for i := 0; i < 3; i++ {
		s.Failure("n", "polka", 1)
	}
	if s.Second("n", nil) != "" {
		t.Fatal("offered while cooling")
	}
}

func TestSuccessEndsPauseButNotTheOneForFreezes(t *testing.T) {
	s := newSel(t, false)
	for i := 0; i < 6; i++ {
		s.Failure("n", "ru-a", 1)
	}
	if s.arm("n", "ru-a").CoolUntil <= now() {
		t.Fatal("no pause after failures")
	}
	s.Success("n", "ru-a", time.Second)
	if s.arm("n", "ru-a").CoolUntil > now() {
		t.Fatal("still put aside although it works")
	}
	s.Freeze("n", "ru-b", 14000, 9, time.Second)
	if !s.Freeze("n", "ru-b", 14000, 9, time.Second) {
		t.Fatal("no burst")
	}
	s.Success("n", "ru-b", time.Second) // a small check passes on a path that freezes
	s.Fresh("n")
	if s.arm("n", "ru-b").CoolUntil <= now() {
		t.Fatal("a small check ended the pause for freezes")
	}
}

func TestFailingPathIsCheckedRarely(t *testing.T) {
	s := newSel(t, false)
	probed := func() bool {
		for _, v := range s.NeedsProbe("n", false) {
			if v.ID == "ru-b" {
				return true
			}
		}
		return false
	}
	for i := 0; i < 5; i++ {
		s.Failure("n", "ru-b", 0.5)
	}
	if !probed() {
		t.Fatal("nothing works here, but the checks have become rare")
	}
	s.Success("n", "ru-a", time.Second)
	if probed() {
		t.Fatal("checked again at once although another path works")
	}
	s.arm("n", "ru-b").LastFail = now() - 13*60 // 5 in a row: 12 minutes
	if !probed() {
		t.Fatal("not checked after the pause")
	}
	for i := 0; i < 90; i++ {
		s.Failure("n", "ru-b", 0.5)
	}
	if p := s.probePause(s.arm("n", "ru-b").FailsRow); p != ProbeRare.Seconds() {
		t.Fatalf("pause %v", p)
	}
	if len(s.NeedsProbe("n", true)) != 2 {
		t.Fatal("a forced check must take every path")
	}
}

func TestHold(t *testing.T) {
	s := newSel(t, false)
	s.Hold(true)
	s.Failure("n", "ru-a", 1)
	s.Freeze("n", "ru-a", 1, 1, 0)
	s.Freeze("n", "ru-a", 1, 1, 0)
	s.Hold(false)
	if a := s.arm("n", "ru-a"); a.Losses != 0 || a.CoolUntil > now() {
		t.Fatalf("counted while held: %+v", a)
	}
}
