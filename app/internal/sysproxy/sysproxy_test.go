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
