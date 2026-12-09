//go:build !windows

package cores

import (
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"tunnelapp/internal/sysbin"
)


func stopProcess(cmd *exec.Cmd) { cmd.Process.Signal(syscall.SIGTERM) }

// bindToUs: nothing on unix; KillStale covers a parent that died without cleanup.
func bindToUs(cmd *exec.Cmd) {}

func ownsProcess(pid int, cfgBase, dir string) bool {
	out, err := sysbin.Command("ps", "-o", "command=", "-p", strconv.Itoa(pid)).Output()
	return err == nil && strings.Contains(string(out), filepath.Join(dir, cfgBase))
}
