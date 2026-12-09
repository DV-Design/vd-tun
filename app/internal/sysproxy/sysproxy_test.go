package sysproxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBypassIsLocalOnly(t *testing.T) {
	need := map[string]bool{"localhost": false, "127.0.0.1": false}
	for _, b := range Bypass {
		if _, ok := need[b]; ok {
			need[b] = true
		}
		if b == "*.ru" || b == "*.su" {
			t.Errorf("bypass holds %s: Russian sites are the local proxy's job (VPNDomains)", b)
		}
	}
	for k, ok := range need {
		if !ok {
			t.Errorf("bypass list lacks %s", k)
		}
	}
}

func TestIsRU(t *testing.T) {
	for host, want := range map[string]bool{"ya.ru": true, "YA.RU.": true, "пример.xn--p1ai": true, "mail.su": true,
		"example-spb.ru": false, "www.example-spb.ru": false, "notexample-spb.ru": true,
		"example.com": false, "ru.example.com": false, "ru": true} {
		if IsRU(host) != want {
			t.Errorf("IsRU(%q) = %v", host, !want)
		}
	}
	if !ViaVPN("x.example-spb.ru") || ViaVPN("ya.ru") {
		t.Error("ViaVPN")
	}
}

func TestSaveKeepsTheOldestState(t *testing.T) {
	p := filepath.Join(t.TempDir(), "prev.json")
	if err := save(p, map[string]string{"k": "users own"}); err != nil {
		t.Fatal(err)
	}
	save(p, map[string]string{"k": "ours"}) // a second Set must not overwrite the user's settings
	d, ok := load(p)
	if !ok || d["k"] != "users own" {
		t.Fatalf("saved state %v", d)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("saved state mode %v", st.Mode())
	}
}

func TestRestoreWithoutSavedIsNoop(t *testing.T) {
	if err := Restore(filepath.Join(t.TempDir(), "none.json")); err != nil {
		t.Fatal(err)
	}
}

func TestSetVPNDomains(t *testing.T) {
	defer SetVPNDomains(nil)
	if SetVPNDomains(nil) || len(VPNDomains()) != len(DefaultVPNDomains) {
		t.Fatal("nil must keep the built-in list")
	}
	if !SetVPNDomains([]string{" Example.RU. ", "bad name.ru", "example.ru", "x.su"}) {
		t.Fatal("change not reported")
	}
	if got := strings.Join(VPNDomains(), ","); got != "example.ru,x.su" {
		t.Fatalf("list %q", got)
	}
	if IsRU("www.example.ru") || !IsRU("example-spb.ru") {
		t.Fatal("profile list not in force")
	}
	if SetVPNDomains([]string{"example.ru", "x.su"}) {
		t.Fatal("same list reported as a change")
	}
	if !SetVPNDomains([]string{}) || len(VPNDomains()) != 0 {
		t.Fatal("an empty profile list must clear it")
	}
}

func TestSetDNS(t *testing.T) {
	defer SetDNS("")
	if DNS() != "" {
		t.Fatal("default must be the built-in DoH")
	}
	for _, bad := range []string{"1.1.1.1", "10.0.0.1:53", "127.0.0.1:53", "192.168.1.1:53", "example.com:53", "1.2.3.4:0", "[fd00::1]:53"} {
		if ValidDNS(bad) {
			t.Fatalf("%q must be refused", bad)
		}
	}
	if !SetDNS(" 198.51.100.20:53 ") || DNS() != "198.51.100.20:53" {
		t.Fatalf("set: %q", DNS())
	}
	if SetDNS("198.51.100.20:53") {
		t.Fatal("same value must not report a change")
	}
	if !SetDNS("10.0.0.1:53") || DNS() != "" {
		t.Fatal("a bad value falls back to the built-in DoH")
	}
}

func TestProfileSettings(t *testing.T) {
	defer func() {
		SetRUDomains(nil)
		SetDirectDNS("")
		SetGeoIPURL("")
		SetCheckURL("")
		SetSpeedURL("")
	}()
	if strings.Join(RUDomains(), ",") != strings.Join(DefaultRUDomains, ",") || DirectDNS() != DefaultDirectDNS ||
		GeoIPURL() != DefaultGeoIPURL || CheckURL() != DefaultCheckURL || SpeedTemplate() != "" {
		t.Fatal("defaults")
	}
	if !SetRUDomains([]string{" RU ", ".su", "bad zone", "ru"}) || strings.Join(RUDomains(), ",") != "ru,su" {
		t.Fatalf("ru list %v", RUDomains())
	}
	if !IsRU("ya.ru") || IsRU("example.com") || !IsRU("x.su") || IsRU("x.moscow") {
		t.Fatal("IsRU must follow the profile's list")
	}
	if !SetRUDomains([]string{"bad zone"}) || len(RUDomains()) != len(DefaultRUDomains) {
		t.Fatal("an unusable list keeps the built-in one")
	}
	if !SetDirectDNS("77.88.8.1:53") || DirectDNS() != "77.88.8.1:53" || !SetDirectDNS("192.168.1.1:53") ||
		DirectDNS() != DefaultDirectDNS {
		t.Fatal("direct DNS")
	}
	for _, bad := range []string{"http://x.ru/a", "https://", "ftp://x.ru", "https://u:p@x.ru/", "https://x.ru/a b",
		"https://x.ru/\"onload", strings.Repeat("https://x.ru/", 50)} {
		if ValidURL(bad) {
			t.Fatalf("%q must be refused", bad)
		}
	}
	if !SetGeoIPURL("https://203.0.113.10:8443/geoip-ru.srs") || GeoIPURL() != "https://203.0.113.10:8443/geoip-ru.srs" {
		t.Fatal("geoip")
	}
	if !SetCheckURL("https://cp.cloudflare.com/") || CheckURL() != "https://cp.cloudflare.com/" || !SetCheckURL("bad") ||
		CheckURL() != DefaultCheckURL {
		t.Fatal("check URL")
	}
	if SetSpeedURL("https://speed.example/down") || SpeedTemplate() != "" {
		t.Fatal("a speed URL without {bytes} must be refused")
	}
	if !SetSpeedURL("https://speed.example/down?bytes={bytes}") || SpeedTemplate() != "https://speed.example/down?bytes={bytes}" {
		t.Fatal("speed template")
	}
}
