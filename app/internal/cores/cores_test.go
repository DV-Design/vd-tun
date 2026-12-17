package cores

import (
	"encoding/json"
	"net"
	"strings"
	"testing"

	"tunnelapp/internal/bundle"
)

func mgr(t *testing.T) *Manager {
	m := New(t.TempDir(), "/fake/sing-box", "/fake/xray", 42000, func(string) {})
	return m
}

func variants() []bundle.Variant {
	return []bundle.Variant{
		{ID: "a", Tags: []string{"ru-entry"}, Prior: []float64{4, 1},
			SingBox: json.RawMessage(`{"type":"vless","server":"203.0.113.10","server_port":443}`),
			Xray:    json.RawMessage(`{"protocol":"vless","settings":{"vnext":[{"address":"203.0.113.10"}]}}`)},
		{ID: "x", Tags: []string{"ru-entry"},
			Xray: json.RawMessage(`{"protocol":"vless","settings":{"vnext":[{"address":"203.0.113.10"}]}}`)},
		{ID: "none", Tags: []string{"ru-entry"}},
	}
}

func TestAssignPrefersSingBoxAndSkipsUnusable(t *testing.T) {
	m := mgr(t)
	vs := m.Assign(variants())
	if len(vs) != 2 || vs[0].Core != "singbox" || vs[1].Core != "xray" || vs[0].Prior != [2]float64{4, 1} {
		t.Fatalf("assign: %+v %+v", vs[0], vs[1])
	}
	if vs[0].Port == vs[1].Port {
		t.Fatal("two variants on one port")
	}
	m.Bins["singbox"] = ""
	vs = m.Assign(variants())
	if len(vs) != 2 || vs[0].Core != "xray" {
		t.Fatal("without sing-box the variant must fall back to Xray")
	}
}

func TestConfigOnlyOwnOutbounds(t *testing.T) {
	m := mgr(t)
	m.Assign(variants())
	for _, core := range []string{"singbox", "xray"} {
		cfg, err := m.config(core)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(cfg)
		s := string(b)
		for _, bad := range []string{`"direct"`, `"freedom"`, `"blackhole"`} {
			if strings.Contains(s, bad) {
				t.Fatalf("%s config has %s: %s", core, bad, s)
			}
		}
		if !strings.Contains(s, `"127.0.0.1"`) || strings.Contains(s, `"0.0.0.0"`) {
			t.Fatalf("%s inbounds must listen on loopback only: %s", core, s)
		}
	}
}

func TestForbiddenOutbounds(t *testing.T) {
	for _, raw := range []string{
		`{"type":"direct"}`, `{"type":"selector"}`, `{"type":"vless","detour":"d"}`, `{}`,
	} {
		m := mgr(t)
		m.Bins["xray"] = ""
		m.Assign([]bundle.Variant{{ID: "v", SingBox: json.RawMessage(raw)}})
		if _, err := m.config("singbox"); err == nil {
			t.Errorf("sing-box outbound %s accepted", raw)
		}
	}
	for _, raw := range []string{
		`{"protocol":"freedom"}`, `{"protocol":"blackhole"}`,
		`{"protocol":"vless","streamSettings":{"sockopt":{"dialerProxy":"x"}}}`,
	} {
		m := mgr(t)
		m.Bins["singbox"] = ""
		m.Assign([]bundle.Variant{{ID: "v", Xray: json.RawMessage(raw)}})
		if _, err := m.config("xray"); err == nil {
			t.Errorf("xray outbound %s accepted", raw)
		}
	}
}

func TestFreePortSkipsBusy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	busy := ln.Addr().(*net.TCPAddr).Port
	m := mgr(t)
	if p := m.freePort(busy, map[int]bool{}); p == busy {
		t.Fatalf("got busy port %d", p)
	}
	if p := m.freePort(busy+1, map[int]bool{busy + 1: true}); p == busy+1 {
		t.Fatal("port already given to another variant reused")
	}
}

// an outbound with a carrier dials our local port, the same one after a refresh
func TestCarrierForward(t *testing.T) {
	m := mgr(t)
	vs := append(variants(), bundle.Variant{ID: "c", Tags: []string{"reserve"}, Via: &bundle.Via{Kind: "call", SingBox: []byte(`{"type":"vless","server":"1.2.3.4","server_port":5}`)}})
	out := m.Assign(vs)
	p := m.Forward("c")
	if v := out[len(out)-1]; v.ID != "c" || !v.Via || p == 0 || p == v.Port {
		t.Fatalf("%+v %d", v, p)
	}
	ob, err := m.outbound("singbox", out[len(out)-1])
	if err != nil || ob["server"] != "127.0.0.1" || ob["server_port"] != p {
		t.Fatalf("%v %v", ob, err)
	}
	m.Assign(vs)
	if m.Forward("c") != p {
		t.Fatal("the port moved")
	}
}
