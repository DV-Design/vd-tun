// Package sysproxy points the OS proxy settings at the local mixed port, and puts back what was there before.
//
// Russian sites go direct, everything else through the tunnel. The OS bypass list holds only local addresses: it
// cannot say "*.ru except VPNDomains", so the local proxy itself sends Russian sites direct (IsRU). The previous settings are saved
// to a file before the first change, so a crash is repaired on the next start (Restore is idempotent).
package sysproxy

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
)

// ---- settings from the signed profile (0.3.9): each has a built-in default used while the profile has none.

// DefaultRUDomains go direct (suffixes without dot), unless listed in VPNDomains; the profile may replace them
// ("ru_domains").
var DefaultRUDomains = []string{"ru", "su", "xn--p1ai", "xn--p1acf", "xn--80asehdb", "xn--d1acj3b", "moscow", "tatar"}

// MaxRUDomains: the macOS root helper takes at most this many.
const MaxRUDomains = 64

var ruList atomic.Value

// RUDomains: the Russian suffixes in force.
func RUDomains() []string { return ruList.Load().([]string) }

// SetRUDomains: nil = the built-in list; otherwise the profile's, bad names dropped (an empty result keeps the
// built-in list: "nothing is Russian" would only be a mistake). Reports whether the list in force changed.
func SetRUDomains(l []string) bool {
	next := DefaultRUDomains
	if l != nil {
		var got []string
		seen := map[string]bool{}
		for _, d := range l {
			d = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "."), ".")
			if ValidDomain(d) && !seen[d] && len(got) < MaxRUDomains {
				seen[d] = true
				got = append(got, d)
			}
		}
		if len(got) > 0 {
			next = got
		}
	}
	if strings.Join(next, ",") == strings.Join(RUDomains(), ",") {
		return false
	}
	ruList.Store(next)
	return true
}

// DefaultDirectDNS: the resolver asked directly for Russian names (Android); the profile: "direct_dns".
const DefaultDirectDNS = "77.88.8.8:53"

var directDNS atomic.Value

// DirectDNS: "ip:port" in force.
func DirectDNS() string { return directDNS.Load().(string) }

// SetDirectDNS: "" or a bad value = the built-in one. Reports whether it changed.
func SetDirectDNS(s string) bool {
	s = strings.TrimSpace(s)
	if ValidDNS(s) {
		s = netip.MustParseAddrPort(s).String()
	} else {
		s = DefaultDirectDNS
	}
	if s == DirectDNS() {
		return false
	}
	directDNS.Store(s)
	return true
}

// URLs from the profile: the GeoIP rule set for whole-computer mode ("geoip_url"), the path check that must answer
// 204 ("check_url") and the download for direct-path speed checks with "{bytes}" for its size ("speed_url").
const (
	DefaultGeoIPURL = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs"
	DefaultCheckURL = "https://www.gstatic.com/generate_204"
)

var geoipURL, checkURL, speedURL atomic.Value

// GeoIPURL, CheckURL: in force. SpeedTemplate: the profile's template, "" = the app's own test URLs.
func GeoIPURL() string      { return geoipURL.Load().(string) }
func CheckURL() string      { return checkURL.Load().(string) }
func SpeedTemplate() string { return speedURL.Load().(string) }

// ValidURL: https, a host, no spaces, at most 512 characters.
func ValidURL(s string) bool {
	if s == "" || len(s) > 512 || strings.ContainsAny(s, " \t\r\n\"'<>") {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

func setURL(v *atomic.Value, s, def string, ok func(string) bool) bool {
	s = strings.TrimSpace(s)
	if !ok(s) {
		s = def
	}
	if s == v.Load().(string) {
		return false
	}
	v.Store(s)
	return true
}

// SetGeoIPURL, SetCheckURL, SetSpeedURL: "" or a bad value = the default. Report whether it changed.
func SetGeoIPURL(s string) bool { return setURL(&geoipURL, s, DefaultGeoIPURL, ValidURL) }
func SetCheckURL(s string) bool { return setURL(&checkURL, s, DefaultCheckURL, ValidURL) }
func SetSpeedURL(s string) bool {
	return setURL(&speedURL, s, "", func(s string) bool { return ValidURL(s) && strings.Contains(s, "{bytes}") })
}

func init() {
	ruList.Store(DefaultRUDomains)
	directDNS.Store(DefaultDirectDNS)
	geoipURL.Store(DefaultGeoIPURL)
	checkURL.Store(DefaultCheckURL)
	speedURL.Store("")
}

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

// dnsServer: our resolver, asked through the tunnel over TCP ("ip:port"); "" = DoH 1.1.1.1 through the tunnel.
// The signed profile sets it ("dns"), like the VPN list.
var dnsServer atomic.Value

func init() { dnsServer.Store("") }

// DNS: the resolver in force, "ip:port" or "" for the built-in DoH.
func DNS() string { return dnsServer.Load().(string) }

// ValidDNS: an IP literal with a port, a public address (the exit refuses private ones).
func ValidDNS(s string) bool {
	ap, err := netip.ParseAddrPort(s)
	if err != nil || ap.Port() == 0 {
		return false
	}
	a := ap.Addr().Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate()
}

// SetDNS: "" or a bad value = the built-in DoH. Reports whether the resolver in force changed.
func SetDNS(s string) bool {
	s = strings.TrimSpace(s)
	if !ValidDNS(s) {
		s = ""
	} else {
		s = netip.MustParseAddrPort(s).String()
	}
	if s == DNS() {
		return false
	}
	dnsServer.Store(s)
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
func IsRU(host string) bool { return under(host, RUDomains()) && !ViaVPN(host) }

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
