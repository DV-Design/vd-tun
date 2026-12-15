package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tunnelapp/internal/front"
	"tunnelapp/internal/netid"
	"tunnelapp/internal/profile"
)

// The app sees only the hashed id (netid.Current), so the kind must be found from that one.
func TestNetKindHidesTheNetwork(t *testing.T) {
	defer netid.Set("", "")
	for id, want := range map[string]string{
		"cell|25001": "cell:25001", "cell|": "cell", "cell|25001; drop": "cell", "wifi|192.168.1.1|home.lan": "wifi",
		"net|10.0.0.1|": "other",
	} {
		if got := netid.Kind(given(id)); got != want {
			t.Errorf("kind of %q = %q, want %q", id, got, want)
		}
	}
	if got := netid.Kind("3f9a0c"); got != "desktop" {
		t.Errorf("unknown id: %q", got)
	}
}

// given sets the network as the Android app does and returns the id the rest of the app gets.
func given(id string) string {
	netid.Set(id, "label")
	nid, _ := netid.Current()
	return nid
}

func TestReportCountsTakesAndPutsBack(t *testing.T) {
	r := newReportAgg()
	r.add(given("cell|25002"), front.Event{"ev": "probe", "v": "ru-a", "ok": true, "ttfb_ms": int64(300)})
	r.add(given("cell|25002"), front.Event{"ev": "probe", "v": "ru-a", "ok": true, "ttfb_ms": int64(500)})
	r.add(given("cell|25002"), front.Event{"ev": "probe", "v": "ru-a", "ok": false, "ttfb_ms": int64(0)})
	r.add(given("cell|25002"), front.Event{"ev": "freeze", "v": "ru-a", "bytes": 16000})
	r.add(given("wifi|x|y"), front.Event{"ev": "race_fail", "v": "ru-b", "err": "eof"})
	r.add(given("wifi|x|y"), front.Event{"ev": "conn_failed", "port": 443})
	r.add(given("wifi|x|y"), front.Event{"ev": "mode", "mode": "tun"}) // not counted
	b := r.take("tun")
	if b == nil {
		t.Fatal("nothing taken")
	}
	a := b.Nets["cell:25002"]["ru-a"]
	if a.OK != 2 || a.Fail != 1 || a.TTFBms != 800 || a.Freeze != 1 || b.Nets["wifi"]["ru-b"].RaceFail != 1 || b.ConnFail["wifi"] != 1 {
		t.Fatalf("counts: %+v %+v %v", a, b.Nets["wifi"]["ru-b"], b.ConnFail)
	}
	raw, _ := json.Marshal(b)
	for _, leak := range []string{"x|y", "192.168", "home", "eof", "16000"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("summary carries %q: %s", leak, raw)
		}
	}
	if r.take("tun") != nil {
		t.Fatal("not reset after take")
	}
	r.putBack(b)
	if c := r.take("tun"); c == nil || c.Nets["cell:25002"]["ru-a"].OK != 2 {
		t.Fatal("put back lost counts")
	}
}

// On by default; the summary goes to the profile's server (pin checked) at /vdtun-report; off is kept and drops it.
func TestShareStatsOnByDefaultAndOffIsKept(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var got atomic.Value
	var hits atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == reportPath {
			hits.Add(1)
			b, _ := io.ReadAll(r.Body)
			got.Store(string(b))
			w.WriteHeader(204)
			return
		}
		w.Write(signed(priv, "ann", 5, "", 1))
	}))
	defer s.Close()
	link := profile.Link{URL: s.URL + "/tok/vdtun.json", Pin: profile.PinOf(s.Certificate())}.String()
	dir := t.TempDir()
	if _, err := Import(dir, pub, link, nil); err != nil {
		t.Fatal(err)
	}
	// no proxy cores in tests: a paused profile starts without paths and still has its link
	os.WriteFile(filepath.Join(dir, "bundle.json"), signed(priv, "ann", 6, "suspended", 0), 0o600)
	a, err := New(Config{PubKey: pub, StateDir: dir, Listen: freeLocal(t)})
	if err != nil {
		t.Fatal(err)
	}
	if !a.ShareStats() || !a.reportDue() {
		t.Fatal("not on by default")
	}
	a.tel.emit(front.Event{"ev": "probe", "v": "v", "ok": true, "ttfb_ms": int64(120)})
	a.SetShareStats(false) // what was gathered is dropped
	if a.ShareStats() || ShareStatsIn(dir) {
		t.Fatal("the choice to turn it off was not kept")
	}
	if a.rep.take("") != nil {
		t.Fatal("kept counts gathered while off")
	}
	a.SetShareStats(true)
	if !a.ShareStats() {
		t.Fatal("not on")
	}
	a.tel.emit(front.Event{"ev": "probe", "v": "v", "ok": true, "ttfb_ms": int64(120)})
	a.sendReport(context.Background())
	body, _ := got.Load().(string)
	if hits.Load() != 1 || !strings.Contains(body, `"ttfb_ms":120`) || strings.Contains(body, "tok") {
		t.Fatalf("report: hits=%d body=%s", hits.Load(), body)
	}
	if a.reportDue() {
		t.Fatal("due again right after one was sent")
	}
	old := time.Now().Add(-reportEvery - time.Minute)
	os.Chtimes(filepath.Join(dir, sentFile), old, old)
	if !a.reportDue() {
		t.Fatal("not due after 6 hours")
	}
	a.sendReport(context.Background()) // nothing new: nothing sent
	if hits.Load() != 1 {
		t.Fatal("empty summary sent")
	}
}
