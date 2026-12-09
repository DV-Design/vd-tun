// Package sysbin finds OS tools (route, networksetup, netsh, ps...) only in the system directories, never via
// PATH: in TUN mode the app runs with administrator rights, and a planted binary earlier in PATH would run too.
package sysbin

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

func dirs() []string {
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return []string{filepath.Join(root, "System32")}
	}
	return []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}
}

// Path: absolute path of a system tool, or "" if it is not in a system directory.
func Path(name string) string {
	if runtime.GOOS == "windows" && filepath.Ext(name) == "" {
		name += ".exe"
	}
	for _, d := range dirs() {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

// Command is exec.Command for a system tool (no console window on Windows); a missing tool gives a command that
// fails to start.
func Command(name string, args ...string) *exec.Cmd {
	p := Path(name)
	if p == "" {
		p = filepath.Join(dirs()[0], "missing-"+name)
	}
	return Hide(exec.Command(p, args...))
}
