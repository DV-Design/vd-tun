package app

import (
	"strings"
	"testing"
	"time"

	"tunnelapp/internal/bundle"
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
	for _, c := range []struct{ liked, system, want string }{
		{"", "android", "back call"}, {wayCall, "android", "call back"}, {"", "darwin", "call"}, {wayCall, "darwin", "call"},
	} {
		if got := strings.Join(boostWays(c.liked, c.system), " "); got != c.want {
			t.Errorf("%s, liked %q: %s, want %s", c.system, c.liked, got, c.want)
		}
	}
}

func TestUsable(t *testing.T) {
	vs := []bundle.Variant{{ID: "ru"}, {ID: "ru-call", Via: &bundle.Via{Kind: "call"}}, {ID: "it"}, {ID: "it-boost", Via: &bundle.Via{Kind: "back"}},
		{ID: "ru-sklad", Via: &bundle.Via{Kind: "sklad"}}}
	if got := usable(vs, "windows"); len(got) != 3 || got[0].ID != "ru" || got[1].ID != "it" || got[2].ID != "ru-sklad" {
		t.Error(got)
	}
	for _, s := range []string{"darwin", "android", "linux"} {
		if len(usable(vs, s)) != 5 {
			t.Error(s)
		}
	}
}
