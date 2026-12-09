//go:build darwin

package i18n

import (
	"os/exec"
	"strings"
)

// osLanguage: first entry of the user's preferred languages, e.g. "ru-RU".
func osLanguage() string {
	out, err := exec.Command("/usr/bin/defaults", "read", "-g", "AppleLanguages").Output()
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.Trim(strings.TrimSpace(l), `",()`)
		if l != "" {
			return l
		}
	}
	return ""
}
