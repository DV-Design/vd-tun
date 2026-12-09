//go:build !windows && !darwin

package main

// macOS: the window minimizes to the Dock as usual; closing it leaves VD-TUN in the menu bar.
func raiseWindow() bool { return false }
func closeAppWindow()   {}
func watchMinimize()    {}
