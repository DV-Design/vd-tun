//go:build !windows

package sysbin

// AllowFrom: only Windows asks before a program may take connections.
func AllowFrom(string) error { return nil }
