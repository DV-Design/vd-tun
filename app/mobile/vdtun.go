// Package vdtun is the Android side of VD-TUN, bound to Java with gomobile (class vdtun.Vdtun).
//
// The Java app owns the VpnService; this package runs the controller (our proxy + the cores, started from the
// app's native library folder as libxray.so / libsingbox.so) and the network stack on the TUN descriptor.
// The app leaves itself out of its own VPN, so the cores' sockets and direct connections never loop back.
package vdtun

import (
	_ "embed"
	"encoding/json"
	"errors"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"sync"

	"tunnelapp/internal/app"
	"tunnelapp/internal/bundle"
	"tunnelapp/internal/mobiletun"
	"tunnelapp/internal/netid"
	"tunnelapp/internal/sysproxy"
)

//go:embed tactics.pub
var pub []byte

const (
	listen = "127.0.0.1:10808"
	status = "127.0.0.1:19091"
)

var (
	mu      sync.Mutex
	a       *app.App
	st      *mobiletun.Stack
	h       *mobiletun.Handler
	dir     string
	libDir  string
	lang    = "en"
	lastErr string
)

// Init: where to keep the profile and learning (app files dir) and where the cores are (nativeLibraryDir).
func Init(stateDir, nativeLibDir string) {
	mu.Lock()
	defer mu.Unlock()
	dir, libDir = stateDir, nativeLibDir
	os.MkdirAll(dir, 0o700)
	lp := filepath.Join(dir, "vd-tun.log")
	if st, err := os.Stat(lp); err == nil && st.Size() > 1<<20 {
		os.Rename(lp, lp+".1")
	}
	if f, err := os.OpenFile(lp, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		log.SetOutput(f)
	}
	log.SetFlags(log.Ldate | log.Ltime)
}

// Import adds the profile behind a link; "" on success, else the reason.
func Import(link string) string {
	pk, _ := bundle.ParsePublicKey(pub)
	mu.Lock()
	var via *url.URL
	if a != nil {
		via, _ = url.Parse("socks5h://" + listen)
	}
	d := dir
	mu.Unlock()
	pl, err := app.Import(d, pk, link, via)
	if err != nil {
		log.Printf("import: %v", err)
		return err.Error()
	}
	log.Printf("profile %s v%d added", pl.User, pl.Version)
	return ""
}

// HasProfile: a usable profile is stored.
func HasProfile() bool {
	mu.Lock()
	d := dir
	mu.Unlock()
	_, err := os.Stat(filepath.Join(d, "bundle.json"))
	return err == nil
}

// Start runs the controller; "" on success. Restarts it if it runs (e.g. after a new profile).
func Start(allowDirect bool) string {
	Stop()
	pk, _ := bundle.ParsePublicKey(pub)
	mu.Lock()
	defer mu.Unlock()
	x, err := app.New(app.Config{PubKey: pk, Listen: listen, Status: status, StateDir: dir,
		SingBox: filepath.Join(libDir, "libsingbox.so"), Xray: filepath.Join(libDir, "libxray.so"),
		BasePort: 42000, AllowDirect: allowDirect, Mode: app.ModeOff})
	if err == nil {
		x.SetLang(lang)
		err = x.Start()
		if err != nil {
			x.Stop()
		}
	}
	if err != nil {
		lastErr = err.Error()
		if errors.Is(err, app.ErrNoProfile) {
			lastErr = "no_profile"
		}
		log.Printf("start: %v", err)
		return lastErr
	}
	a, lastErr = x, ""
	return ""
}

// StartTun takes the VpnService descriptor (detached: ours to close) and carries its traffic.
func StartTun(fd int, mtu int) string {
	mu.Lock()
	defer mu.Unlock()
	if a == nil {
		return "not started"
	}
	if st != nil {
		st.Close()
		st = nil
	}
	h = mobiletun.New(mobiletun.Config{Socks: listen, RUDomains: sysproxy.RUDomains,
		Log: func(s string) { log.Print(s) }})
	s, err := mobiletun.Start(fd, uint32(mtu), h)
	if err != nil {
		log.Printf("tun: %v", err)
		return err.Error()
	}
	st = s
	return ""
}

// Stop ends the network stack and the controller (cores stop with it).
func Stop() {
	mu.Lock()
	s, x := st, a
	st, a, h = nil, nil, nil
	mu.Unlock()
	if s != nil {
		s.Close()
	}
	if x != nil {
		x.Stop()
	}
}

func RefreshNow() {
	mu.Lock()
	x := a
	mu.Unlock()
	if x != nil {
		x.RefreshNow()
	}
}

func SetAllowDirect(on bool) {
	mu.Lock()
	x := a
	mu.Unlock()
	if x != nil {
		x.SetAllowDirect(on)
	}
}

// SetNetwork: the system's idea of the current network (Wi-Fi name or operator); learning is kept per network.
func SetNetwork(id, label string) { netid.Set(id, label) }

func SetLang(l string) {
	mu.Lock()
	lang = l
	x := a
	mu.Unlock()
	if x != nil {
		x.SetLang(l)
	}
}

// Status: JSON for the screen.
func Status() string {
	mu.Lock()
	x, e, hh := a, lastErr, h
	mu.Unlock()
	out := map[string]interface{}{"running": x != nil, "error": e}
	if x != nil {
		pst, user, notice := x.Profile()
		s := x.Status()
		out["profile"], out["user"], out["notice"] = pst, user, notice
		out["healthy"], out["network"] = x.HealthyPaths(), x.NetLabel()
		out["allow_direct"] = x.AllowDirect()
		out["front"] = s["front"]
		// direct paths to the exit: how many are allowed and how long ago the freshest one worked (-1: never);
		// the screen switches the option back off when none works after the user turned it on
		dn, dage := 0, -1
		for _, r := range x.Sel.Snapshot(x.NetID()).Variants {
			if v := x.Sel.Variant(r.ID); v == nil || !v.Has("direct-foreign") || !r.Allowed {
				continue
			}
			dn++
			if r.OKAgeS >= 0 && !r.Cooling && (dage < 0 || r.OKAgeS < dage) {
				dage = r.OKAgeS
			}
		}
		out["direct_paths"], out["direct_ok_age_s"], out["net_id"] = dn, dage, x.NetID()
		out["uptime_s"], out["threshold_network"] = s["uptime_s"], s["threshold_network"]
	}
	if hh != nil {
		hh.Stats.Lock()
		out["tun"] = map[string]int64{"tcp": hh.Stats.TCP, "tcp_direct": hh.Stats.TCPDirect, "dns": hh.Stats.DNS,
			"dns_direct": hh.Stats.DNSDirect, "udp_dropped": hh.Stats.UDPDropped,
			"up": hh.Up.Load(), "down": hh.Down.Load()}
		hh.Stats.Unlock()
	}
	b, _ := json.Marshal(out)
	return string(b)
}
