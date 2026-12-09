// Package sysproxy points the OS proxy settings at the local mixed port, and puts back what was there before.
//
// Russian sites go around the proxy (OS bypass list), everything else through it. The previous settings are saved
// to a file before the first change, so a crash is repaired on the next start (Restore is idempotent).
package sysproxy

import (
	"encoding/json"
	"os"
	"strings"
)

// RUDomains go around the proxy (direct), together with local addresses (localNets, per OS syntax).
var RUDomains = []string{"ru", "su", "xn--p1ai", "xn--p1acf", "xn--80asehdb", "xn--d1acj3b", "moscow", "tatar"}

var Bypass = func() []string {
	b := append([]string{"localhost", "127.0.0.1", "::1", "*.local"}, localNets...)
	for _, d := range RUDomains {
		b = append(b, "*."+d)
	}
	return b
}()

type saved struct {
	OS   string            `json:"os"`
	Data map[string]string `json:"data"`
}

func save(path string, d map[string]string) error {
	if _, err := os.Stat(path); err == nil {
		return nil // the oldest saved state is the user's own; never overwrite it with ours
	}
	b, _ := json.MarshalIndent(saved{OS: osName, Data: d}, "", " ")
	return os.WriteFile(path, b, 0o600)
}

func load(path string) (map[string]string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var s saved
	if json.Unmarshal(b, &s) != nil || s.OS != osName {
		return nil, false
	}
	return s.Data, true
}

// Set: savePath keeps the user's previous settings. host:port is our mixed listener.
func Set(savePath, hostport string) error { return set(savePath, hostport) }

// Restore puts the saved settings back (no-op if nothing was saved) and removes the saved file.
func Restore(savePath string) error {
	d, ok := load(savePath)
	if !ok {
		return nil
	}
	if err := restore(d); err != nil {
		return err
	}
	return os.Remove(savePath)
}

func splitHostPort(hp string) (string, string) {
	i := strings.LastIndexByte(hp, ':')
	if i < 0 {
		return hp, ""
	}
	return hp[:i], hp[i+1:]
}
