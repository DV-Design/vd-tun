//go:build !darwin && !windows

package sysproxy

import "errors"

var localNets = []string{}

const osName = "other"

func set(savePath, hostport string) error {
	return errors.New("system proxy: not supported on this OS; point apps at " + hostport + " or use TUN mode")
}

func restore(d map[string]string) error { return nil }
