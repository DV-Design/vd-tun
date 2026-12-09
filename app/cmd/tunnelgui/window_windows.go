package main

import (
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows/registry"

	"tunnelapp/internal/sysbin"
)

// openWindow shows the page as an app window of Microsoft Edge (part of Windows 10/11): no tabs, no address bar,
// its own profile folder so the user's browser is left alone. Without Edge: the default browser.
func openWindow(u string) {
	if e := edgePath(); e != "" {
		prof := filepath.Join(dir, "window")
		if c, err := os.UserCacheDir(); err == nil { // %LOCALAPPDATA%: the browser profile should not roam
			prof = filepath.Join(c, "VD-TUN", "window")
		}
		cmd := sysbin.Hide(exec.Command(e, "--app="+u, "--user-data-dir="+prof, "--window-size=460,760",
			"--no-first-run", "--no-default-browser-check", "--disable-sync", "--disable-extensions"))
		if cmd.Start() == nil {
			go cmd.Wait()
			return
		}
	}
	sysbin.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
}

func edgePath() string {
	for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		k, err := registry.OpenKey(root, `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe`, registry.QUERY_VALUE)
		if err == nil {
			p, _, err := k.GetStringValue("")
			k.Close()
			if err == nil && fileExists(p) {
				return p
			}
		}
	}
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"} {
		if d := os.Getenv(env); d != "" {
			if p := filepath.Join(d, "Microsoft", "Edge", "Application", "msedge.exe"); fileExists(p) {
				return p
			}
		}
	}
	return ""
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}
