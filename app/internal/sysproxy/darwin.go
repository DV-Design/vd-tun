//go:build darwin

package sysproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"tunnelapp/internal/sysbin"
)

var localNets = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"}

const osName = "darwin"

func ns(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, sysbin.Path("networksetup"), args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("networksetup %s: %v: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// services: enabled network services (Wi-Fi, Ethernet, ...). Disabled ones start with '*'.
func services() ([]string, error) {
	out, err := ns("-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	var s []string
	for i, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if i == 0 || l == "" || strings.HasPrefix(l, "*") {
			continue
		}
		s = append(s, l)
	}
	return s, nil
}

var reEnabled = regexp.MustCompile(`(?m)^Enabled: (\w+)`)
var reServer = regexp.MustCompile(`(?m)^Server: (.*)$`)
var rePort = regexp.MustCompile(`(?m)^Port: (\d+)`)

type kindState struct{ On, Server, Port string }

var kinds = []string{"webproxy", "securewebproxy", "socksfirewallproxy"}

func get(svc, kind string) kindState {
	out, _ := ns("-get"+kind, svc)
	f := func(re *regexp.Regexp) string {
		if m := re.FindStringSubmatch(out); m != nil {
			return strings.TrimSpace(m[1])
		}
		return ""
	}
	return kindState{f(reEnabled), f(reServer), f(rePort)}
}

func set(savePath, hostport string) error {
	svcs, err := services()
	if err != nil {
		return err
	}
	prev := map[string]string{}
	for _, s := range svcs {
		for _, k := range kinds {
			b, _ := json.Marshal(get(s, k))
			prev[s+"\x00"+k] = string(b)
		}
		out, _ := ns("-getproxybypassdomains", s)
		prev[s+"\x00bypass"] = out
	}
	if err := save(savePath, prev); err != nil {
		return err
	}
	h, p := splitHostPort(hostport)
	for _, s := range svcs {
		for _, k := range kinds {
			if _, err := ns("-set"+k, s, h, p); err != nil {
				return err
			}
			if _, err := ns("-set"+k+"state", s, "on"); err != nil {
				return err
			}
		}
		if _, err := ns(append([]string{"-setproxybypassdomains", s}, Bypass...)...); err != nil {
			return err
		}
	}
	return nil
}

func restore(d map[string]string) error {
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for key, val := range d {
		parts := strings.SplitN(key, "\x00", 2)
		svc, k := parts[0], parts[1]
		if k == "bypass" {
			var doms []string
			for _, l := range strings.Split(val, "\n") {
				l = strings.TrimSpace(l)
				if l != "" && !strings.HasPrefix(l, "There aren't any") {
					doms = append(doms, l)
				}
			}
			if len(doms) == 0 {
				doms = []string{"Empty"}
			}
			_, err := ns(append([]string{"-setproxybypassdomains", svc}, doms...)...)
			keep(err)
			continue
		}
		var st kindState
		json.Unmarshal([]byte(val), &st)
		if st.Server != "" && st.Port != "" && st.Port != "0" {
			_, err := ns("-set"+k, svc, st.Server, st.Port)
			keep(err)
		}
		state := "off"
		if st.On == "Yes" {
			state = "on"
		}
		_, err := ns("-set"+k+"state", svc, state)
		keep(err)
	}
	return firstErr
}
