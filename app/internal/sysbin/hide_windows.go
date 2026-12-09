//go:build windows

package sysbin

import (
	"os/exec"
	"syscall"
)

const createNoWindow = 0x08000000

// Hide: a console child gets no console window. Our program has no console (-H=windowsgui), so without this every
// console tool we start (route, arp, netsh, the cores and their config checks) flashes a black window.
// Only CREATE_NO_WINDOW: windowed programs (Edge, Explorer via rundll32) ignore it and still show normally,
// while HideWindow would start them hidden.
func Hide(cmd *exec.Cmd) *exec.Cmd {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= createNoWindow
	return cmd
}
