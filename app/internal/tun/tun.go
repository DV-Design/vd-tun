// Package tun builds the sing-box config for "whole computer" mode: a TUN device takes all traffic;
// Russian sites (domains + GeoIP) and local networks go direct, everything else into our mixed port,
// where the controller races paths. Our servers' addresses are excluded from the TUN routes, so the cores'
// own connections never loop back into it.
//
// UDP: DNS is answered by sing-box (foreign names over DoH through the tunnel, Russian names by the local
// resolver). QUIC to foreign sites is rejected so browsers fall back to TCP; other foreign UDP is rejected too
// for now (the controller carries TCP only) - it never leaves the computer directly.
package tun

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sort"

	"tunnelapp/internal/bundle"
)

const GeoIPRU = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs"

// ServerIPs: every server address used by the variants (IPs only; names are resolved here once).
func ServerIPs(vs []bundle.Variant) []string {
	set := map[string]bool{}
	add := func(h string) {
		if h == "" {
			return
		}
		if a, err := netip.ParseAddr(h); err == nil {
			set[a.String()] = true
			return
		}
		if ips, err := net.LookupIP(h); err == nil {
			for _, ip := range ips {
				if a, ok := netip.AddrFromSlice(ip); ok {
					set[a.Unmap().String()] = true
				}
			}
		}
	}
	for _, v := range vs {
		if v.Via != nil {
			h, _, _ := net.SplitHostPort(v.Via.Addr)
			add(h)
		}
		var sb struct {
			Server string `json:"server"`
		}
		if json.Unmarshal(v.SingBox, &sb) == nil {
			add(sb.Server)
		}
		var xr struct {
			Settings struct {
				Vnext []struct {
					Address string `json:"address"`
				} `json:"vnext"`
				Address string `json:"address"`
			} `json:"settings"`
		}
		if json.Unmarshal(v.Xray, &xr) == nil {
			for _, n := range xr.Settings.Vnext {
				add(n.Address)
			}
			add(xr.Settings.Address)
		}
	}
	var out []string
	for ip := range set {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

func prefixes(ips []string) []string {
	var p []string
	for _, ip := range ips {
		a, err := netip.ParseAddr(ip)
		if err != nil || a.IsLoopback() {
			continue
		}
		p = append(p, netip.PrefixFrom(a, a.BitLen()).String())
	}
	return p
}

type Options struct {
	Mixed      string   // our mixed listener, host:port
	ServerIPs  []string // excluded from TUN
	RUDomains  []string // suffixes without dot: ru, su, xn--p1ai...
	VPNDomains []string // always through the tunnel, before the Russian rules (may be empty)
	DNS        string   // our resolver "ip:port", asked over TCP through the tunnel; "" = DoH 1.1.1.1
	GeoIPURL   string   // GeoIP-RU rule set; "" = GeoIPRU
	RuleSetDir string   // where sing-box caches the GeoIP rule set
}

func Config(o Options) (map[string]interface{}, error) {
	h, p, err := net.SplitHostPort(o.Mixed)
	if err != nil {
		return nil, err
	}
	var port int
	fmt.Sscan(p, &port)
	if h == "" || h == "0.0.0.0" {
		h = "127.0.0.1"
	}
	type M = map[string]interface{}
	dnsRules := []M{{"domain_suffix": o.RUDomains, "server": "local"}}
	var vpnRules []M
	if len(o.VPNDomains) > 0 {
		dnsRules = append([]M{{"domain_suffix": o.VPNDomains, "server": "remote"}}, dnsRules...)
		// TCP to the proxy; their UDP (QUIC) is refused like all UDP, so browsers fall back to TCP
		vpnRules = []M{{"domain_suffix": o.VPNDomains, "network": "tcp", "outbound": "proxy"},
			{"domain_suffix": o.VPNDomains, "action": "reject"}}
	}
	geoip := o.GeoIPURL
	if geoip == "" {
		geoip = GeoIPRU
	}
	remote := M{"type": "https", "tag": "remote", "server": "1.1.1.1", "detour": "proxy"}
	if ap, err := netip.ParseAddrPort(o.DNS); err == nil { // our resolver; TCP: the controller carries TCP only
		remote = M{"type": "tcp", "tag": "remote", "server": ap.Addr().String(), "server_port": ap.Port(),
			"detour": "proxy"}
	}
	excl := append(prefixes(o.ServerIPs), "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
		"fc00::/7", "fe80::/10")
	return M{
		"log": M{"level": "warn"},
		"dns": M{
			"servers": []M{
				remote,
				{"type": "local", "tag": "local"},
			},
			"rules":    dnsRules,
			"final":    "remote",
			"strategy": "ipv4_only",
		},
		"inbounds": []M{{
			"type": "tun", "tag": "tun-in", "interface_name": tunName,
			"address": []string{"172.19.0.1/30"}, "mtu": 1500,
			"auto_route": true, "strict_route": true, "stack": "mixed",
			"route_exclude_address": excl,
		}},
		"outbounds": []M{
			{"type": "socks", "tag": "proxy", "server": h, "server_port": port, "version": "5"},
			{"type": "direct", "tag": "direct"},
		},
		"route": M{
			"rules": append(append([]M{
				{"action": "sniff"},
				{"protocol": "dns", "action": "hijack-dns"},
				{"ip_is_private": true, "outbound": "direct"},
			}, vpnRules...), M{"domain_suffix": o.RUDomains, "outbound": "direct"},
				M{"rule_set": []string{"geoip-ru"}, "outbound": "direct"},
				M{"network": "udp", "action": "reject"},
			),
			"rule_set": []M{{
				"type": "remote", "tag": "geoip-ru", "format": "binary", "url": geoip,
				"download_detour": "proxy", "update_interval": "72h",
			}},
			"final":                   "proxy",
			"auto_detect_interface":   true,
			"default_domain_resolver": "local",
		},
		"experimental": M{"cache_file": M{"enabled": true, "path": o.RuleSetDir + "/singbox-cache.db"}},
	}, nil
}
