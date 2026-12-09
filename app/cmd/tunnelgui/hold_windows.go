package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"

	"tunnelapp/internal/sysbin"
)

var held []*os.File // kept open for the life of the process

// holdFile checks the extracted bytes. When running as administrator (TUN mode) it also keeps the file open with
// read sharing only (no write or delete sharing), so a non-elevated program cannot swap it while we run.
func holdFile(p string, want []byte) error {
	if !sysbin.Elevated() {
		if !sameFile(p, want) {
			return fmt.Errorf("extracted file differs")
		}
		return nil
	}
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), p)
	if !sameContent(f, want) {
		f.Close()
		return fmt.Errorf("extracted file differs")
	}
	held = append(held, f)
	return nil
}
