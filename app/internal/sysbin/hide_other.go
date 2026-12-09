//go:build !windows

package sysbin

import "os/exec"

// Hide: only Windows opens console windows for child processes.
func Hide(cmd *exec.Cmd) *exec.Cmd { return cmd }
