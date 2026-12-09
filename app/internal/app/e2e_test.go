//go:build e2e

// End-to-end test with the real cores and the real servers.
//
//	VDTUN_E2E_BUNDLE=../out/<user>/bundle.json VDTUN_E2E_CORES=../out/cores/darwin-arm64 \
//	  go test -tags e2e -race -run E2E -v ./internal/app
//
// The bundle's payload is re-signed here with a throwaway key (so the test can also serve a "newer" bundle
// for the refresh check); nothing is written outside a temp dir and no system setting is touched.
package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tunnelapp/internal/profile"
)

const italyIP = "198.51.100.20"

var sourceURL string

func resign(t *testing.T, raw []byte, priv ed25519.PrivateKey, edit func(map[string]interface{})) []byte {
	var d map[string]string
	json.Unmarshal(raw, &d)
	data, _ := base64.StdEncoding.DecodeString(d["payload"])
	var p map[string]interface{}
	json.Unmarshal(data, &p)
	p["expires"] = time.Now().Add(24 * time.Hour).Unix()
	p["sources"] = []string{sourceURL}
	edit(p)
	data, _ = json.Marshal(p)
	out, _ := json.Marshal(map[string]string{"format": "tunnelctl/2",
		"payload": base64.StdEncoding.EncodeToString(data),
		"sig":     base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data))})
	return out
}

func freePort(t *testing.T) string {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	return ln.Addr().String()
}

func get(t *testing.T, proxy, u string) (string, int) {
	pu, _ := url.Parse(proxy)
	cl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true},
		Timeout: 20 * time.Second}
	resp, err := cl.Get(u)
	if err != nil {
		return err.Error(), 0
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return strings.TrimSpace(string(b)), resp.StatusCode
}

func TestE2E(t *testing.T) {
	bpath, cores := os.Getenv("VDTUN_E2E_BUNDLE"), os.Getenv("VDTUN_E2E_CORES")
	if bpath == "" || cores == "" {
		t.Skip("set VDTUN_E2E_BUNDLE and VDTUN_E2E_CORES")
	}
	orig, err := os.ReadFile(bpath)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)

	// a "subscription server" that will later serve v+1
	var served atomic.Value
	served.Store([]byte("not yet"))
	var hits atomic.Int32
	src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write(served.Load().([]byte))
	}))
	defer src.Close()
	sourceURL = profile.Link{URL: src.URL + "/b", Pin: profile.PinOf(src.Certificate())}.String()

	var version float64
	v1 := resign(t, orig, priv, func(p map[string]interface{}) {
		version = p["version"].(float64)
	})
	dir := t.TempDir()
	bf := filepath.Join(dir, "given.json")
	os.WriteFile(bf, v1, 0o600)

	listen, status := freePort(t), freePort(t)
	cfg := Config{Bundle: bf, PubKey: pub, Listen: listen, Status: status, StateDir: filepath.Join(dir, "state"),
		SingBox: filepath.Join(cores, "sing-box"), Xray: filepath.Join(cores, "xray"), BasePort: 46000, Mode: ModeOff}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	defer func() {
		if !stopped {
			a.Stop()
		}
	}()

	// 1. probes: nothing counts as working before it worked; RU paths come up, direct ones stay off
	if n := a.HealthyPaths(); n != 0 {
		t.Fatalf("%d paths reported healthy before any probe", n)
	}
	deadline := time.Now().Add(40 * time.Second)
	for a.HealthyPaths() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Second)
	}
	if a.HealthyPaths() == 0 {
		t.Fatal("no healthy path after 40 s")
	}
	for _, r := range a.Sel.Snapshot(a.NetID()).Variants {
		if strings.HasPrefix(r.ID, "it-") && r.Allowed {
			t.Fatalf("direct path %s allowed by default", r.ID)
		}
	}
	t.Logf("healthy paths: %d", a.HealthyPaths())

	// 2. traffic: SOCKS5 and HTTP proxy, exit in Italy
	for _, proxy := range []string{"socks5h://" + listen, "http://" + listen} {
		ip, code := get(t, proxy, "https://api.ipify.org")
		if code != 200 || ip != italyIP {
			t.Fatalf("%s: exit %q (%d), want %s", proxy, ip, code, italyIP)
		}
	}
	if _, code := get(t, "http://"+listen, "http://example.com/"); code != 200 {
		t.Fatalf("plain HTTP through the proxy: %d", code)
	}
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		go func() {
			_, code := get(t, "socks5h://"+listen, "https://www.gstatic.com/generate_204")
			if code != 204 {
				errs <- fmt.Errorf("code %d", code)
				return
			}
			errs <- nil
		}()
	}
	for i := 0; i < 20; i++ {
		if e := <-errs; e != nil {
			t.Fatalf("parallel request: %v", e)
		}
	}

	// 3. status page: works for loopback, refuses a rebinding Host
	resp, err := http.Get("http://" + status + "/status")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("status: %v", err)
	}
	var st map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&st)
	resp.Body.Close()
	if st["mode"] != ModeOff || st["allow_direct"] != false || len(st["variants"].([]interface{})) == 0 {
		t.Fatalf("status: %v", st)
	}
	req, _ := http.NewRequest("GET", "http://"+status+"/status", nil)
	req.Host = "attacker.example"
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 403 {
		t.Fatalf("rebinding Host not refused")
	}

	// 4. a core dies: traffic continues, the core comes back
	cs := a.Cores.Status()
	pid, ok := cs["xray"].(int)
	if !ok {
		t.Fatalf("xray not running: %v", cs)
	}
	p, _ := os.FindProcess(pid)
	p.Kill()
	okCount := 0
	for i := 0; i < 10; i++ {
		if _, code := get(t, "socks5h://"+listen, "https://www.gstatic.com/generate_204"); code == 204 {
			okCount++
		}
	}
	if okCount < 8 {
		t.Fatalf("only %d/10 requests while a core was down", okCount)
	}
	time.Sleep(4 * time.Second)
	if np, ok := a.Cores.Status()["xray"].(int); !ok || np == pid {
		t.Fatalf("xray not restarted: %v", a.Cores.Status())
	}

	// 5. refresh: an older bundle is refused (anti-rollback), a newer one is applied
	served.Store(resign(t, orig, priv, func(p map[string]interface{}) { p["version"] = version - 1 }))
	a.lastRefresh.Store(0)
	a.refresh("test-old")
	if a.payload.Version != int64(version) {
		t.Fatal("rolled back to an older bundle")
	}
	served.Store(resign(t, orig, priv, func(p map[string]interface{}) {
		p["version"] = version + 1
		p["policy"] = map[string]interface{}{"race_k": 2.0, "allow_direct": true}
	}))
	a.lastRefresh.Store(0)
	a.refresh("test-new")
	if a.payload.Version != int64(version)+1 || a.Sel.P().RaceK != 2 || a.AllowDirect() {
		t.Fatalf("newer bundle: v%d race_k %d direct %v", a.payload.Version, a.Sel.P().RaceK, a.AllowDirect())
	}
	if hits.Load() < 2 {
		t.Fatal("source not asked")
	}
	if _, code := get(t, "socks5h://"+listen, "https://www.gstatic.com/generate_204"); code != 204 {
		t.Fatal("no traffic after the bundle was swapped")
	}
	// a bundle signed by another key is refused
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	served.Store(resign(t, orig, other, func(p map[string]interface{}) { p["version"] = version + 5 }))
	a.lastRefresh.Store(0)
	before := hits.Load()
	a.refresh("test-forged")
	if hits.Load() == before {
		t.Fatal("forged-bundle check did not reach the source")
	}
	if a.payload.Version != int64(version)+1 {
		t.Fatal("accepted a forged bundle")
	}

	// 5b. remote switch-off and back: suspended (no paths, the notice is shown), then active again
	served.Store(resign(t, orig, priv, func(p map[string]interface{}) {
		p["version"] = version + 6
		p["status"] = "suspended"
		p["notice"] = map[string]interface{}{"en": "Paused", "ru": "Приостановлено"}
	}))
	a.SetLang("ru")
	a.RefreshNow()
	if st, _, n := a.Profile(); st != "suspended" || n != "Приостановлено" {
		t.Fatalf("suspended profile: %s %q", st, n)
	}
	for core, v := range a.Cores.Status() {
		if _, running := v.(int); running {
			t.Fatalf("%s still running while suspended", core)
		}
	}
	if _, code := get(t, "socks5h://"+listen, "https://www.gstatic.com/generate_204"); code == 204 {
		t.Fatal("traffic passes while suspended")
	}
	served.Store(resign(t, orig, priv, func(p map[string]interface{}) { p["version"] = version + 7 }))
	a.RefreshNow()
	if st, _, _ := a.Profile(); st != "active" {
		t.Fatalf("not active again: %s", st)
	}
	time.Sleep(3 * time.Second)
	if ip, code := get(t, "socks5h://"+listen, "https://api.ipify.org"); code != 200 || ip != italyIP {
		t.Fatalf("after resume: %d %q", code, ip)
	}

	// 6. stop: cores gone, and a restart finds no stale processes
	a.Stop()
	stopped = true
	time.Sleep(time.Second)
	out, _ := exec.Command("pgrep", "-f", filepath.Join(dir, "state")).Output()
	if strings.TrimSpace(string(out)) != "" {
		t.Fatalf("cores left running: %s", out)
	}
}
