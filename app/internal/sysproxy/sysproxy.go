// Package sysproxy points the OS proxy settings at the local mixed port, and puts back what was there before.
//
// Russian sites go direct, everything else through the tunnel. The OS bypass list holds only local addresses: it
// cannot say "*.ru except VPNDomains", so the local proxy itself sends Russian sites direct (IsRU). The previous settings are saved
// to a file before the first change, so a crash is repaired on the next start (Restore is idempotent).
package sysproxy

import (
	"encoding/json"
	"os"
	"strings"
	"sync/atomic"
)

// RUDomains go direct (suffixes without dot), unless listed in VPNDomains.
var RUDomains = []string{"ru", "su", "xn--p1ai", "xn--p1acf", "xn--80asehdb", "xn--d1acj3b", "moscow", "tatar"}

// DefaultVPNDomains: used while the profile carries no list of its own (profiles before 2026-12-09).
var DefaultVPNDomains = []string{"example-spb.ru"}

// vpnList: domains that always go through the tunnel although they are Russian (RU suffix, RU addresses);
// subdomains too. The signed profile sets it ("vpn_domains"), so the list changes without a new app version.
var vpnList atomic.Value

func init() { vpnList.Store(DefaultVPNDomains) }

// VPNDomains: the list in force.
func VPNDomains() []string { return vpnList.Load().([]string) }

// MaxVPNDomains: more than this in a profile is cut off.
const MaxVPNDomains = 256

// SetVPNDomains: nil = the built-in list; otherwise the profile's (even empty), bad names dropped.
// Reports whether the list in force changed.
func SetVPNDomains(l []string) bool {
	next := DefaultVPNDomains
	if l != nil {
		next = []string{}
		seen := map[string]bool{}
		for _, d := range l {
			d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
			if ValidDomain(d) && !seen[d] && len(next) < MaxVPNDomains {
				seen[d] = true
				next = append(next, d)
			}
		}
	}
	if strings.Join(next, ",") == strings.Join(VPNDomains(), ",") {
		return false
	}
	vpnList.Store(next)
	return true
}

// ValidDomain: lower-case letters, digits, '-' and '.', 1..253 characters, no empty labels.
func ValidDomain(d string) bool {
	if len(d) == 0 || len(d) > 253 || d[0] == '.' || d[len(d)-1] == '.' || strings.Contains(d, "..") {
		return false
	}
	for _, c := range d {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// Bypass: what the OS sends around the proxy - local addresses only (localNets, per OS syntax).
var Bypass = append([]string{"localhost", "127.0.0.1", "::1", "*.local"}, localNets...)

func under(host string, suffixes []string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	for _, d := range suffixes {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// ViaVPN: host is one of VPNDomains or under one.
func ViaVPN(host string) bool { return under(host, VPNDomains()) }

// IsRU: host goes direct - a Russian suffix and not in VPNDomains.
func IsRU(host string) bool { return under(host, RUDomains) && !ViaVPN(host) }

type saved struct {
	OS   string            `json:"os"`
	Data map[string]string `json:"data"`
}

func save(path string, d map[string]string) error {
	if _, err := os.Stat(path); err == nil {
		return nil // the oldest saved state is the user's own; never overwrite it with ours
	}
	b, _ := json.MarshalIndent(saved{OS: osName, Data: d}, "", " ")
	return os.WriteFile(path, b, 0o600)
}

func load(path string) (map[string]string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var s saved
	if json.Unmarshal(b, &s) != nil || s.OS != osName {
		return nil, false
	}
	return s.Data, true
}

// Set: savePath keeps the user's previous settings. host:port is our mixed listener.
func Set(savePath, hostport string) error { return set(savePath, hostport) }

// Restore puts the saved settings back (no-op if nothing was saved) and removes the saved file.
func Restore(savePath string) error {
	d, ok := load(savePath)
	if !ok {
		return nil
	}
	if err := restore(d); err != nil {
		return err
	}
	return os.Remove(savePath)
}

func splitHostPort(hp string) (string, string) {
	i := strings.LastIndexByte(hp, ':')
	if i < 0 {
		return hp, ""
	}
	return hp[:i], hp[i+1:]
}
