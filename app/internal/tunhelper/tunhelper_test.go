package tunhelper

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tunnelapp/internal/sysproxy"
)

// fakeSingBox: "check" passes, "run" writes its pid and waits; the config it got is kept for the test.
func fakeSingBox(t *testing.T, dir string) string {
	p := filepath.Join(dir, "sing-box")
	os.WriteFile(p, []byte("#!/bin/sh\nif [ \"$1\" = check ]; then exit 0; fi\necho $$ > \""+dir+"/pid\"\nexec sleep 60\n"), 0o755)
	return p
}

func running(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, "pid"))
	if err != nil {
		return false
	}
	return exec.Command("kill", "-0", strings.TrimSpace(string(b))).Run() == nil
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if f() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(what)
}

func TestHelperStartStopAndClientGone(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(t.TempDir(), "h.sock")
	s := &Server{UID: os.Getuid(), SingBox: fakeSingBox(t, dir), Dir: dir, Version: "v1"}
	ln, err := s.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.Serve(ln)
	if fi, _ := os.Stat(sock); fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v", fi.Mode().Perm())
	}
	cl := NewClient(sock)
	if v, err := cl.Version(); err != nil || v != "v1" {
		t.Fatalf("version %q %v", v, err)
	}
	// bad input never reaches sing-box
	for _, bad := range []struct {
		port int
		ips  []string
	}{{0, nil}, {70000, nil}, {1080, []string{"1.2.3.4; rm -rf /"}}} {
		if err := cl.Start(bad.port, bad.ips); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	for _, bad := range []request{
		{Op: "start", Port: 1080, RU: []string{"ru; rm -rf /"}},
		{Op: "start", Port: 1080, GeoIP: "http://example.com/x.srs"},
		{Op: "start", Port: 1080, GeoIP: "https://x/\"; touch /tmp/p"},
		{Op: "start", Port: 1080, DNS: "10.0.0.1:53"},
	} {
		if _, err := cl.call(bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	// the profile's settings reach the helper's config
	sysproxy.SetRUDomains([]string{"ru", "by"})
	sysproxy.SetGeoIPURL("https://example.com/geoip-ru.srs")
	sysproxy.SetDNS("203.0.113.5:53")
	defer func() { sysproxy.SetRUDomains(nil); sysproxy.SetGeoIPURL(""); sysproxy.SetDNS("") }()
	if err := cl.Start(1080, []string{"203.0.113.10", "198.51.100.20"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "sing-box not started", func() bool { return running(dir) })
	var cfg map[string]interface{}
	b, _ := os.ReadFile(filepath.Join(dir, "tun.json"))
	json.Unmarshal(b, &cfg)
	out := cfg["outbounds"].([]interface{})[0].(map[string]interface{})
	if out["server"] != "127.0.0.1" || out["server_port"].(float64) != 1080 {
		t.Fatalf("proxy outbound %v", out)
	}
	if !strings.Contains(string(b), "203.0.113.10/32") {
		t.Fatal("server address not kept out of the tunnel")
	}
	for _, want := range []string{`"by"`, "https://example.com/geoip-ru.srs", `"203.0.113.5"`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("profile setting %s missing from the helper's config", want)
		}
	}
	// another client cannot stop someone else's tunnel
	other := NewClient(sock)
	other.Stop()
	time.Sleep(200 * time.Millisecond)
	if !running(dir) {
		t.Fatal("stopped by another connection")
	}
	// the app goes away (crash, quit): the tunnel goes too
	cl.mu.Lock()
	cl.c.Close()
	cl.mu.Unlock()
	waitFor(t, "tunnel kept after the client went away", func() bool { return !running(dir) })
	// start again and stop on request
	cl2 := NewClient(sock)
	if err := cl2.Start(1080, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "sing-box not started again", func() bool { return running(dir) })
	cl2.Stop()
	waitFor(t, "stop ignored", func() bool { return !running(dir) })
}

func TestHelperReportsFailedStart(t *testing.T) {
	dir := t.TempDir()
	sb := filepath.Join(dir, "sing-box")
	os.WriteFile(sb, []byte("#!/bin/sh\nif [ \"$1\" = check ]; then exit 0; fi\nexit 1\n"), 0o755)
	sock := filepath.Join(t.TempDir(), "h.sock")
	s := &Server{UID: os.Getuid(), SingBox: sb, Dir: dir}
	ln, _ := s.Listen(sock)
	defer ln.Close()
	go s.Serve(ln)
	if err := NewClient(sock).Start(1080, nil); err == nil {
		t.Fatal("a sing-box that died at once reported as started")
	}
}

func TestHostname(t *testing.T) {
	for d, want := range map[string]bool{"example-spb.ru": true, "a.b": true, "": false, ".ru": false, "a..ru": false,
		"A.ru": false, "a.ru.": false, `a"b.ru`: false, "a b.ru": false} {
		if sysproxy.ValidDomain(d) != want {
			t.Errorf("hostname(%q) = %v", d, !want)
		}
	}
}
