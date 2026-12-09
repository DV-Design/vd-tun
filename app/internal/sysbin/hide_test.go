package sysbin

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every program the app starts on Windows must go through Hide (or Command, which calls it): otherwise a console
// window flashes on the user's screen, every 10 seconds for the network check.
func TestEveryChildProcessIsHidden(t *testing.T) {
	call := regexp.MustCompile(`exec\.Command(Context)?\(`)
	nonWindows := regexp.MustCompile(`(?m)^//go:build .*(!windows|darwin|linux|android)`)
	n := 0
	err := filepath.WalkDir("../..", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		base := filepath.Base(p)
		for _, suf := range []string{"_darwin.go", "_linux.go", "_unix.go", "_other.go", "_android.go"} {
			if strings.HasSuffix(base, suf) {
				return nil
			}
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if nonWindows.Match(b) {
			return nil
		}
		for i, line := range strings.Split(string(b), "\n") {
			if call.MatchString(line) && !strings.Contains(line, "Hide(") {
				t.Errorf("%s:%d: child process without sysbin.Hide: %s", p, i+1, strings.TrimSpace(line))
			}
			if call.MatchString(line) {
				n++
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 5 {
		t.Fatalf("found only %d process starts: the scan is not looking at the code", n)
	}
}
