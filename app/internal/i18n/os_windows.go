//go:build windows

package i18n

import "syscall"

// osLanguage: Windows UI language; primary language id 0x19 is Russian.
func osLanguage() string {
	p := syscall.NewLazyDLL("kernel32.dll").NewProc("GetUserDefaultUILanguage")
	id, _, _ := p.Call()
	if id&0x3ff == 0x19 {
		return "ru"
	}
	return "en"
}
