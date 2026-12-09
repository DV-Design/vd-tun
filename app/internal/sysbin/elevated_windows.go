//go:build windows

package sysbin

import "golang.org/x/sys/windows"

// Elevated: running as root / administrator.
func Elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }
