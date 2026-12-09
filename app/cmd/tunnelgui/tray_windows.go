package main

// Minimize to the tray: the window is an Edge app window (another process), so we watch it. When it is minimized
// we hide it (it leaves the taskbar; VD-TUN stays in the tray), and the tray icon or "Open VD-TUN" shows it again.

import (
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32dll          = windows.NewLazySystemDLL("user32.dll")
	procGetWindowTextW = user32dll.NewProc("GetWindowTextW")
	procIsIconic       = user32dll.NewProc("IsIconic")
	procShowWindow     = user32dll.NewProc("ShowWindow")
	procSetForeground  = user32dll.NewProc("SetForegroundWindow")
	procPostMessageW   = user32dll.NewProc("PostMessageW")
	findMu             sync.Mutex
	found              windows.HWND
	enumCallback       = windows.NewCallback(enumProc) // created once: Windows keeps a limited number of callbacks
)

const (
	swHide    = 0
	swShow    = 5
	swRestore = 9
	wmClose   = 0x0010
	winTitle  = "VD-TUN" // the page's <title>; an app window shows only that
)

func enumProc(h windows.HWND, _ uintptr) uintptr {
	var cls [64]uint16
	if n, _ := windows.GetClassName(h, &cls[0], int32(len(cls))); n == 0 || windows.UTF16ToString(cls[:n]) != "Chrome_WidgetWin_1" {
		return 1
	}
	var title [32]uint16
	n, _, _ := procGetWindowTextW.Call(uintptr(h), uintptr(unsafe.Pointer(&title[0])), uintptr(len(title)))
	if windows.UTF16ToString(title[:n]) == winTitle {
		found = h
		return 0 // stop
	}
	return 1
}

// appWindow: our window (visible or hidden by us), or 0.
func appWindow() windows.HWND {
	findMu.Lock()
	defer findMu.Unlock()
	found = 0
	windows.EnumWindows(enumCallback, nil)
	return found
}

// raiseWindow shows the existing window (restored, in front); false if there is none.
func raiseWindow() bool {
	h := appWindow()
	if h == 0 {
		return false
	}
	procShowWindow.Call(uintptr(h), swShow)
	procShowWindow.Call(uintptr(h), swRestore)
	procSetForeground.Call(uintptr(h))
	return true
}

func closeAppWindow() {
	if h := appWindow(); h != 0 {
		procPostMessageW.Call(uintptr(h), wmClose, 0, 0)
	}
}

// watchMinimize hides the window when it is minimized.
func watchMinimize() {
	for range time.Tick(400 * time.Millisecond) {
		h := appWindow()
		if h == 0 || !windows.IsWindowVisible(h) {
			continue
		}
		if r, _, _ := procIsIconic.Call(uintptr(h)); r != 0 {
			procShowWindow.Call(uintptr(h), swHide)
		}
	}
}
