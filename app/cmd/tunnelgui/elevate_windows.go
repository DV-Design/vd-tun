package main

import (
	"os"

	"golang.org/x/sys/windows"
)

const canElevate = true

// elevatedFlag: this copy was started by "Restart as administrator"; it waits for the old copy to free the port.
const elevatedFlag = "--restarted-as-admin"

// elevate starts this program again with administrator rights (the Windows UAC prompt). The caller quits once
// it started; if the user says no, nothing changes.
func elevate() (restart bool, err error) {
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	args, _ := windows.UTF16PtrFromString(elevatedFlag)
	return true, windows.ShellExecute(0, verb, file, args, nil, windows.SW_SHOWNORMAL)
}

func runHelper(args []string) {}

func setHelper(x interface{}) {}
