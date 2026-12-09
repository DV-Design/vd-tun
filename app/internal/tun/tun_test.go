package tun

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"tunnelapp/internal/bundle"
)

func TestServerIPs(t *testing.T) {
	vs := []bundle.Variant{
		{SingBox: json.RawMessage(`{"server":"203.0.113.10"}`)},
		{Xray: json.RawMessage(`{"settings":{"vnext":[{"address":"198.51.100.20"}]}}`)},
		{SingBox: json.RawMessage(`{"server":"203.0.113.10"}`), Xray: json.RawMessage(`{"settings":{"address":"127.0.0.1"}}`)},
	}
	got := strings.Join(ServerIPs(vs), ",")
	if got != "127.0.0.1,198.51.100.20,203.0.113.10" {
		t.Fatalf("ips %s", got)
	}
}

func TestConfig(t *testing.T) {
	c, err := Config(Options{Mixed: "127.0.0.1:1080", ServerIPs: []string{"203.0.113.10", "127.0.0.1"},
		RUDomains: []string{"ru"}, RuleSetDir: "/tmp"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(c)
	s := string(b)
	for _, want := range []string{`"203.0.113.10/32"`, `"final":"proxy"`, `"server_port":1080`, `"hijack-dns"`,
		`"auto_route":true`, `"strict_route":true`, `"ipv4_only"`} {
		if !strings.Contains(s, want) {
			t.Errorf("config lacks %s", want)
		}
	}
	if strings.Contains(s, `"127.0.0.1/32"`) {
		t.Error("loopback must not be in the exclusion list")
	}
	// order matters: DNS hijack before any direct rule; UDP reject is last before final
	rules := c["route"].(map[string]interface{})["rules"].([]map[string]interface{})
	if rules[1]["action"] != "hijack-dns" || rules[len(rules)-1]["action"] != "reject" {
		t.Fatalf("rule order: %v", rules)
	}
	// remote DNS: DoH 1.1.1.1 by default, our resolver over TCP through the tunnel when the profile names one
	server := func(c map[string]interface{}) map[string]interface{} {
		return c["dns"].(map[string]interface{})["servers"].([]map[string]interface{})[0]
	}
	if s := server(c); s["type"] != "https" || s["server"] != "1.1.1.1" || s["detour"] != "proxy" {
		t.Fatalf("default remote DNS %v", s)
	}
	if !strings.Contains(fmt.Sprint(c["route"]), GeoIPRU) {
		t.Fatal("default GeoIP rule set")
	}
	c, _ = Config(Options{Mixed: "127.0.0.1:1080", RUDomains: []string{"ru"}, DNS: "203.0.113.5:53",
		GeoIPURL: "https://example.com/g.srs"})
	if !strings.Contains(fmt.Sprint(c["route"]), "https://example.com/g.srs") {
		t.Fatal("profile GeoIP rule set")
	}
	if s := server(c); s["type"] != "tcp" || s["server"] != "203.0.113.5" || s["server_port"] != uint16(53) ||
		s["detour"] != "proxy" || s["tag"] != "remote" {
		t.Fatalf("own remote DNS %v", s)
	}
	// VPN domains: before the Russian rules, TCP to the proxy, their UDP refused; DNS through the tunnel
	c, _ = Config(Options{Mixed: "127.0.0.1:1080", RUDomains: []string{"ru"}, VPNDomains: []string{"example-spb.ru"}})
	rules = c["route"].(map[string]interface{})["rules"].([]map[string]interface{})
	vpn, ru := -1, -1
	for i, r := range rules {
		if d, _ := r["domain_suffix"].([]string); len(d) > 0 && d[0] == "example-spb.ru" && vpn < 0 {
			vpn = i
			if r["outbound"] != "proxy" || r["network"] != "tcp" || rules[i+1]["action"] != "reject" {
				t.Fatalf("vpn rules %v %v", r, rules[i+1])
			}
		}
		if d, _ := r["domain_suffix"].([]string); len(d) > 0 && d[0] == "ru" {
			ru = i
		}
	}
	if vpn < 0 || vpn > ru {
		t.Fatalf("vpn rule at %d, ru at %d", vpn, ru)
	}
	dr := c["dns"].(map[string]interface{})["rules"].([]map[string]interface{})
	if dr[0]["server"] != "remote" {
		t.Fatalf("dns rules %v", dr)
	}
	if _, err := Config(Options{Mixed: "bad"}); err == nil {
		t.Error("bad listen address accepted")
	}
}
