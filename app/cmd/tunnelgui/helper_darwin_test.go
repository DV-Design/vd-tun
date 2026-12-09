package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The root install script: valid shell, a valid launchd plist, and the hash check before anything is moved in.
func TestHelperScript(t *testing.T) {
	s := helperScript("/Applications/VD-TUN's copy.app/Contents/MacOS/VD-TUN", "abc123", 501)
	dir := t.TempDir()
	f := filepath.Join(dir, "s.sh")
	os.WriteFile(f, []byte(s), 0o600)
	if out, err := exec.Command("/bin/sh", "-n", f).CombinedOutput(); err != nil {
		t.Fatalf("shell syntax: %v %s", err, out)
	}
	m := regexp.MustCompile(`(?s)printf '%s' '(.*?)' > `).FindStringSubmatch(s)
	if m == nil {
		t.Fatal("no plist in the script")
	}
	pl := filepath.Join(dir, "p.plist")
	os.WriteFile(pl, []byte(m[1]), 0o600)
	if out, err := exec.Command("plutil", "-lint", pl).CombinedOutput(); err != nil {
		t.Fatalf("plist: %v %s", err, out)
	}
	if !strings.Contains(m[1], "<string>501</string>") || !strings.Contains(m[1], "--tun-helper") {
		t.Fatal("plist args")
	}
	if strings.Index(s, "shasum") > strings.Index(s, "mv -f") {
		t.Fatal("moved into place before the hash check")
	}
	if !strings.Contains(s, `'/Applications/VD-TUN'\''s copy.app/Contents/MacOS/VD-TUN'`) {
		t.Fatal("path with a quote not quoted")
	}
}
