package app

import (
	"testing"
	"time"
)

func TestCallRest(t *testing.T) {
	var r callRest
	t0, down := time.Now(), int64(0)
	at := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }
	want := func(s float64, slept bool, d int64, use, changed bool) {
		t.Helper()
		down += d
		if u, c := r.step(slept, down, at(s)); u != use || c != changed {
			t.Fatalf("at %.1f: %v %v, want %v %v", s, u, c, use, changed)
		}
	}
	want(0, false, 1<<20, true, false)
	want(1, true, 0, false, true) // ended: the usual way
	want(2, true, 50<<10, false, false)
	want(4, true, 50<<10, false, false) // a trickle starts nothing
	want(5, true, 60<<10, false, false)
	want(6, true, 100<<10, true, true) // a page: back to the call
	want(7, true, 0, true, false)      // not ringing yet
	want(8, false, 1<<20, true, false) // the new call
	want(400, true, 0, false, true)
}

func TestBoostWays(t *testing.T) {
	if w := boostWays(wayCall); w[0] != wayCall || len(w) != 2 {
		t.Fatal(w)
	}
}
