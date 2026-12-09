//go:build windows

package sysproxy

import (
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

var localNets = []string{"10.*", "172.16.*", "172.17.*", "172.18.*", "172.19.*", "172.2*", "172.30.*", "172.31.*", "192.168.*", "169.254.*"}

const osName = "windows"

const key = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// notify tells WinINet-based apps (Edge, Chrome, most programs) that the settings changed.
func notify() {
	wininet := syscall.NewLazyDLL("wininet.dll")
	p := wininet.NewProc("InternetSetOptionW")
	const settingsChanged, refresh = 39, 37
	p.Call(0, settingsChanged, uintptr(unsafe.Pointer(nil)), 0)
	p.Call(0, refresh, uintptr(unsafe.Pointer(nil)), 0)
}

func set(savePath, hostport string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, key, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	prev := map[string]string{}
	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil && v == 1 {
		prev["ProxyEnable"] = "1"
	} else {
		prev["ProxyEnable"] = "0"
	}
	for _, n := range []string{"ProxyServer", "ProxyOverride"} {
		if v, _, err := k.GetStringValue(n); err == nil {
			prev[n] = v
		}
	}
	if err := save(savePath, prev); err != nil {
		return err
	}
	// HTTP CONNECT for everything (our port speaks it); Windows writes "<local>" for local names.
	over := append([]string{"<local>"}, Bypass...)
	if err := k.SetStringValue("ProxyServer", hostport); err != nil {
		return err
	}
	if err := k.SetStringValue("ProxyOverride", strings.Join(over, ";")); err != nil {
		return err
	}
	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	notify()
	return nil
}

func restore(d map[string]string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, key, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	for _, n := range []string{"ProxyServer", "ProxyOverride"} {
		if v, ok := d[n]; ok {
			k.SetStringValue(n, v)
		} else {
			k.DeleteValue(n)
		}
	}
	en := uint32(0)
	if d["ProxyEnable"] == "1" {
		en = 1
	}
	err = k.SetDWordValue("ProxyEnable", en)
	notify()
	return err
}
