//go:build windows

package sysbin

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

var fwMu sync.Mutex
var fwOK = map[string]bool{}

// AllowFrom makes sure this program may take connections from one address: a rule of the Windows firewall for this
// program and this address only, TCP. Adding it needs administrator rights; without them an existing rule is enough.
func AllowFrom(ip string) error {
	fwMu.Lock()
	defer fwMu.Unlock()
	if fwOK[ip] {
		return nil
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	run := func(a ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		b, err := Hide(exec.CommandContext(ctx, "netsh", append([]string{"advfirewall", "firewall"}, a...)...)).CombinedOutput()
		return string(b), err
	}
	name := "VD-TUN boost " + ip
	out, err := run("show", "rule", "name="+name, "verbose")
	if err == nil && strings.Contains(strings.ToLower(out), strings.ToLower(self)) {
		fwOK[ip] = true
		return nil
	}
	if !Elevated() {
		return errors.New("the Windows firewall needs a rule, and adding it needs administrator rights")
	}
	run("delete", "rule", "name="+name) // the program was somewhere else before
	if _, err = run("add", "rule", "name="+name, "dir=in", "action=allow", "protocol=TCP", "program="+self, "remoteip="+ip, "profile=any"); err != nil {
		return errors.New("the Windows firewall refused the rule")
	}
	fwOK[ip] = true
	return nil
}
