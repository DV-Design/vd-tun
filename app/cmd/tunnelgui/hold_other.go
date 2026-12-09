//go:build !windows

package main

import "fmt"

// holdFile: on macOS/Linux the folder is the user's own (or root's when run with sudo); check the bytes once more.
func holdFile(p string, want []byte) error {
	if !sameFile(p, want) {
		return fmt.Errorf("extracted file differs")
	}
	return nil
}
