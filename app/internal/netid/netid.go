// Package netid gives a stable id per network (home Wi-Fi, MTS, Beeline...) so learning is kept per network.
// Id = hash(interface | gateway MAC or IP | Wi-Fi SSID). Nothing leaves the device.
package netid

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tunnelapp/internal/sysbin"
)

func run(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c := sysbin.Command(name, args...)
	out, _ := sysbin.Hide(exec.CommandContext(ctx, c.Path, c.Args[1:]...)).Output()
	return string(out)
}

func find(re, s string) string {
	m := regexp.MustCompile(re).FindStringSubmatch(s)
	if len(m) > 1 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func darwin() (iface, gw, mac, ssid string) {
	o := run("route", "-n", "get", "default")
	gw, iface = find(`gateway: (\S+)`, o), find(`interface: (\S+)`, o)
	if gw != "" {
		mac = find(`at ([0-9a-f:]{11,17})`, run("arp", "-n", gw))
	}
	if iface != "" {
		ssid = find(` SSID : (.+)`, run("ipconfig", "getsummary", iface))
	}
	return
}

func linux() (iface, gw, mac, ssid string) {
	o := run("ip", "route", "show", "default")
	gw, iface = find(`via (\S+)`, o), find(`dev (\S+)`, o)
	if gw != "" {
		mac = find(`lladdr ([0-9a-f:]{17})`, run("ip", "neigh", "show", gw))
	}
	ssid = strings.TrimSpace(run("iwgetid", "-r"))
	return
}

func windows() (iface, gw, mac, ssid string) {
	o := run("route", "print", "-4", "0.0.0.0")
	gw = find(`(?m)^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)`, o)
	iface = find(`(?m)^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+\S+\s+(\d+\.\d+\.\d+\.\d+)`, o)
	if gw != "" {
		mac = find(`(?i)`+regexp.QuoteMeta(gw)+`\s+([0-9a-f-]{17})`, run("arp", "-a", gw))
	}
	ssid = find(`(?m)^\s*SSID\s*:\s*(.+)$`, run("netsh", "wlan", "show", "interfaces"))
	return
}

var given atomic.Pointer[[2]string]

// Set: the platform tells us the network itself (Android: the app has no shell tools, the system knows the
// Wi-Fi name or the mobile operator). An empty id goes back to detection.
func Set(id, label string) {
	if id == "" {
		given.Store(nil)
		return
	}
	h := sha256.Sum256([]byte("given|" + id))
	k := hex.EncodeToString(h[:])[:12]
	kinds.Store(k, kindOf(id))
	given.Store(&[2]string{k, label})
}

// Given: the id the platform has set, "" if none. Cheap, unlike Current on a computer.
func Given() string {
	if g := given.Load(); g != nil {
		return g[0]
	}
	return ""
}

var kinds sync.Map // network id -> kind: the id is a hash, its kind cannot be read back from it

// Kind: what kind of network an id stands for (cell:<operator code>, cell, wifi, other; "desktop" when the app looked
// the network up itself), without anything that identifies the network.
func Kind(nid string) string {
	if k, ok := kinds.Load(nid); ok {
		return k.(string)
	}
	return "desktop"
}

func kindOf(id string) string {
	switch {
	case strings.HasPrefix(id, "cell|"):
		code := strings.TrimPrefix(id, "cell|")
		if len(code) >= 5 && len(code) <= 6 && strings.Trim(code, "0123456789") == "" {
			return "cell:" + code
		}
		return "cell"
	case strings.HasPrefix(id, "wifi|"):
		return "wifi"
	}
	return "other"
}

// Current returns (id, human label).
func Current() (string, string) {
	if g := given.Load(); g != nil {
		return g[0], g[1]
	}
	var iface, gw, mac, ssid string
	switch runtime.GOOS {
	case "darwin":
		iface, gw, mac, ssid = darwin()
	case "windows":
		iface, gw, mac, ssid = windows()
	default:
		iface, gw, mac, ssid = linux()
	}
	key := iface + "|"
	if mac != "" {
		key += mac
	} else {
		key += gw
	}
	key += "|" + ssid
	h := sha256.Sum256([]byte(key))
	label := ssid
	if label == "" {
		label = iface
	}
	if label == "" {
		label = "unknown"
	}
	return hex.EncodeToString(h[:])[:12], label
}
