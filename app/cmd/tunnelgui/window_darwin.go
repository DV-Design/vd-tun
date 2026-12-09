package main

// macOS: the window is the app's own (an NSWindow with a WKWebView on the local page), not a browser. While it is
// open VD-TUN shows in the Dock and the app switcher with a menu bar (Edit for Cmd+C/Cmd+V); closing it leaves
// VD-TUN in the menu bar, as on Windows the tray. vdtun:// links arrive as Apple Events.

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Cocoa -framework WebKit
#include <stdlib.h>
void vdShow(const char *url, const char *quit, const char *hide, const char *edit, const char *win);
int vdHasWindow(void);
void vdHide(void);
void vdInstallURLHandler(void);
*/
import "C"

import (
	"strings"
	"unsafe"

	"tunnelapp/internal/i18n"
)

func cstr(s string) *C.char { return C.CString(s) }

func nativeShow(u string) {
	cs := []*C.char{cstr(u), cstr(i18n.T("quit")), cstr(i18n.T("mac_hide")), cstr(i18n.T("mac_edit")),
		cstr(i18n.T("mac_window"))}
	C.vdShow(cs[0], cs[1], cs[2], cs[3], cs[4]) // copies the strings before it returns
	for _, c := range cs {
		C.free(unsafe.Pointer(c))
	}
}

func openWindow(u string) { nativeShow(u) }

// raiseWindow: the window was made before (maybe closed to the menu bar): show it again.
func raiseWindow() bool {
	if C.vdHasWindow() == 0 {
		return false
	}
	nativeShow("")
	return true
}

func closeAppWindow() { C.vdHide() }
func watchMinimize()  {}

// registerLinks: the scheme itself is declared in Info.plist; here the running app takes the Apple Event.
func registerLinks() { C.vdInstallURLHandler() }

//export goWindowQuit
func goWindowQuit() { go shutdown() }

//export goOpenURL
func goOpenURL(u *C.char) {
	link := C.GoString(u)
	if !strings.HasPrefix(strings.ToLower(link), "vdtun:") {
		return
	}
	go func() {
		showWindow()
		opMu.Lock()
		defer opMu.Unlock()
		if _, err := importLink(link); err != nil {
			setMsg(err.Error())
		}
	}()
}
