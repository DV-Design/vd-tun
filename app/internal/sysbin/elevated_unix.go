//go:build !windows

package sysbin

import "os"

// Elevated: running as root / administrator.
func Elevated() bool { return os.Geteuid() == 0 }
