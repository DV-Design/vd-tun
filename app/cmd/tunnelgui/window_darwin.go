package main

import (
	"os"
	"path/filepath"

	"tunnelapp/internal/sysbin"
)

// openWindow: an app window of Chrome or Edge when one is installed (no tabs, its own profile folder),
// otherwise a tab in the default browser.
func openWindow(u string) {
	for _, b := range []string{"/Applications/Google Chrome.app", "/Applications/Microsoft Edge.app"} {
		if _, err := os.Stat(b); err == nil {
			if sysbin.Command("open", "-na", b, "--args", "--app="+u, "--user-data-dir="+filepath.Join(dir, "window"),
				"--window-size=460,760", "--no-first-run", "--no-default-browser-check").Run() == nil {
				return
			}
		}
	}
	sysbin.Command("open", u).Start()
}
