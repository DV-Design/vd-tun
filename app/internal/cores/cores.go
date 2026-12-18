// Package cores runs sing-box and/or Xray with one local SOCKS inbound per variant (127.0.0.1:base+i -> variant i).
//
// Every inbound is routed to exactly its own outbound; there is no direct/freedom outbound at all, so a routing
// mistake can never send traffic around the tunnel. Crashed cores are restarted with backoff.
package cores

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"tunnelapp/internal/bundle"
	"tunnelapp/internal/selector"
	"tunnelapp/internal/sysbin"
)

var order = []string{"singbox", "xray"}

func exe(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

// FindBinary: explicit path, else next to our own executable (bundled), else ./cores/, else PATH - but never PATH
// when running as administrator (TUN mode): a binary planted earlier in PATH would run with those rights.
func FindBinary(explicit, name string) string {
	if explicit != "" {
		return explicit
	}
	if self, err := os.Executable(); err == nil {
		d := filepath.Dir(self)
		for _, p := range []string{filepath.Join(d, exe(name)), filepath.Join(d, "cores", exe(name)),
			filepath.Join(d, "..", "Resources", exe(name))} {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
	}
	if sysbin.Elevated() {
		return ""
	}
	if p, err := exec.LookPath(exe(name)); err == nil {
		return p
	}
	return ""
}

type Manager struct {
	Dir      string
	Bins     map[string]string // "singbox" / "xray" -> binary path ("" = not available)
	BasePort int
	Log      func(string)

	mu     sync.Mutex
	items  map[string][]*selector.Variant
	raw    map[string]json.RawMessage // "<core>/<id>" -> outbound JSON
	pids   map[string]int
	exits  map[string]string
	cancel context.CancelFunc
	wg     sync.WaitGroup
	extras map[string]*extra
	fwd    map[string]int // variant with a carrier -> the local port the app listens on for it; kept across refreshes
}

// extra: a process outside the variant set (the TUN-mode sing-box), kept across bundle refreshes.
type extra struct {
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func New(dir, singbox, xray string, basePort int, log func(string)) *Manager {
	return &Manager{Dir: dir, BasePort: basePort, Log: log,
		Bins: map[string]string{"singbox": FindBinary(singbox, "sing-box"), "xray": FindBinary(xray, "xray")},
		pids: map[string]int{}, exits: map[string]string{}, extras: map[string]*extra{}, fwd: map[string]int{}}
}

// Assign picks a core per variant (sing-box first, then Xray) and a local port. Returns the usable variants.
func (m *Manager) Assign(vs []bundle.Variant) []*selector.Variant {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items = map[string][]*selector.Variant{}
	m.raw = map[string]json.RawMessage{}
	var out []*selector.Variant
	used := map[int]bool{}
	for _, p := range m.fwd {
		used[p] = true
	}
	for i, v := range vs {
		core := ""
		for _, c := range order {
			if m.Bins[c] != "" && v.HasCore(c) {
				core = c
				break
			}
		}
		if core == "" {
			continue
		}
		port := m.freePort(m.BasePort+i, used)
		used[port] = true
		sv := &selector.Variant{ID: v.ID, Tags: v.Tags, Port: port, Core: core, Via: v.Via != nil,
			Second: v.Via != nil && v.Via.Kind == "sklad"}
		if len(v.Prior) == 2 {
			sv.Prior = [2]float64{v.Prior[0], v.Prior[1]}
		}
		if v.Via != nil {
			m.raw[core+"/"+v.ID] = v.Via.SingBox
			if m.fwd[v.ID] == 0 {
				m.fwd[v.ID] = m.freePort(m.BasePort+1000+i, used)
				used[m.fwd[v.ID]] = true
			}
		} else if core == "singbox" {
			m.raw[core+"/"+v.ID] = v.SingBox
		} else {
			m.raw[core+"/"+v.ID] = v.Xray
		}
		m.items[core] = append(m.items[core], sv)
		out = append(out, sv)
	}
	return out
}

// Forward: the local port the app has to listen on for a variant with a carrier.
func (m *Manager) Forward(id string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.fwd[id]
}

// freePort: the wanted port if nothing listens there, else the next free one (another app or a second copy
// of us may hold the default range).
func (m *Manager) freePort(want int, used map[int]bool) int {
	for p := want; p < want+2000 && p < 65536; p++ {
		if used[p] {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			ln.Close()
			return p
		}
	}
	return want
}

// Allowed outbound kinds: tunnel protocols only. Anything that could send traffic around the tunnel (direct,
// freedom) or reroute it (selector, urltest, dns, block...) is refused even in a correctly signed bundle.
var allowedOut = map[string]map[string]bool{
	"singbox": {"vless": true, "vmess": true, "trojan": true, "shadowsocks": true, "hysteria2": true, "tuic": true,
		"anytls": true, "shadowtls": true},
	"xray": {"vless": true, "vmess": true, "trojan": true, "shadowsocks": true, "hysteria": true},
}

func (m *Manager) outbound(core string, v *selector.Variant) (map[string]interface{}, error) {
	var ob map[string]interface{}
	if err := json.Unmarshal(m.raw[core+"/"+v.ID], &ob); err != nil {
		return nil, fmt.Errorf("variant %s: %w", v.ID, err)
	}
	kind, _ := ob["type"].(string)
	if core == "xray" {
		kind, _ = ob["protocol"].(string)
	}
	if !allowedOut[core][kind] {
		return nil, fmt.Errorf("variant %s: outbound kind %q is not allowed", v.ID, kind)
	}
	for _, k := range []string{"detour", "dialerProxy"} { // chaining to another outbound
		if _, ok := ob[k]; ok {
			return nil, fmt.Errorf("variant %s: %s is not allowed", v.ID, k)
		}
	}
	if ss, ok := ob["streamSettings"].(map[string]interface{}); ok {
		if so, ok := ss["sockopt"].(map[string]interface{}); ok {
			if _, ok := so["dialerProxy"]; ok {
				return nil, fmt.Errorf("variant %s: dialerProxy is not allowed", v.ID)
			}
		}
	}
	ob["tag"] = "o-" + v.ID
	if v.Via {
		ob["server"], ob["server_port"] = "127.0.0.1", m.fwd[v.ID]
	}
	return ob, nil
}

func (m *Manager) config(core string) (map[string]interface{}, error) {
	var obs, ins, rules []interface{}
	for _, v := range m.items[core] {
		ob, err := m.outbound(core, v)
		if err != nil {
			return nil, err
		}
		obs = append(obs, ob)
		if core == "singbox" {
			ins = append(ins, map[string]interface{}{"type": "socks", "tag": "i-" + v.ID, "listen": "127.0.0.1",
				"listen_port": v.Port})
			rules = append(rules, map[string]interface{}{"inbound": []string{"i-" + v.ID}, "outbound": "o-" + v.ID})
		} else {
			ins = append(ins, map[string]interface{}{"tag": "i-" + v.ID, "listen": "127.0.0.1", "port": v.Port,
				"protocol": "socks", "settings": map[string]interface{}{"udp": false}})
			rules = append(rules, map[string]interface{}{"type": "field", "inboundTag": []string{"i-" + v.ID},
				"outboundTag": "o-" + v.ID})
		}
	}
	if core == "singbox" {
		return map[string]interface{}{"log": map[string]interface{}{"level": "error"}, "inbounds": ins,
			"outbounds": obs, "route": map[string]interface{}{"rules": rules, "final": "o-" + m.items[core][0].ID}}, nil
	}
	return map[string]interface{}{"log": map[string]interface{}{"loglevel": "error"}, "inbounds": ins,
		"outbounds": obs, "routing": map[string]interface{}{"rules": rules}}, nil
}

// Write renders and validates the configs. Returns core -> config path.
func (m *Manager) Write() (map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	paths := map[string]string{}
	for _, core := range order {
		if len(m.items[core]) == 0 {
			continue
		}
		cfg, err := m.config(core)
		if err != nil {
			return nil, err
		}
		b, _ := json.MarshalIndent(cfg, "", " ")
		p := filepath.Join(m.Dir, core+".json")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			return nil, err
		}
		args := []string{"run", "-test", "-c", p}
		if core == "singbox" {
			args = []string{"check", "-c", p}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		out, err := sysbin.Hide(exec.CommandContext(ctx, m.Bins[core], args...)).CombinedOutput()
		cancel()
		if err != nil {
			s := strings.TrimSpace(string(out))
			if len(s) > 400 {
				s = s[len(s)-400:]
			}
			return nil, fmt.Errorf("%s config invalid: %s", core, s)
		}
		paths[core] = p
	}
	return paths, nil
}

func (m *Manager) pidFile() string { return filepath.Join(m.Dir, "cores.pid") }

// KillStale stops cores left running by an earlier copy of us that died without cleaning up
// (only processes whose command line still points at our own config files).
func (m *Manager) KillStale() {
	b, err := os.ReadFile(m.pidFile())
	if err != nil {
		return
	}
	for _, l := range strings.Split(string(b), "\n") {
		pidStr, path, ok := strings.Cut(strings.TrimSpace(l), " ") // the path may contain spaces
		pid, err := strconv.Atoi(pidStr)
		if ok && err == nil && pid > 0 && ownsProcess(pid, filepath.Base(path), m.Dir) {
			if p, err := os.FindProcess(pid); err == nil {
				p.Kill()
				m.Log(fmt.Sprintf("stopped stale core pid %d", pid))
			}
		}
	}
	os.Remove(m.pidFile())
}

func (m *Manager) writePids() {
	var b strings.Builder
	for name, pid := range m.pids {
		fmt.Fprintf(&b, "%d %s\n", pid, filepath.Join(m.Dir, name+".json"))
	}
	os.WriteFile(m.pidFile(), []byte(b.String()), 0o600)
}

func (m *Manager) Start() error {
	paths, err := m.Write()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.cancel = cancel
	m.mu.Unlock()
	for core, p := range paths {
		m.wg.Add(1)
		go m.keep(ctx, &m.wg, core, m.Bins[core], p)
	}
	return nil
}

// StartExtra validates (sing-box check) and runs bin with config path under supervision, as name.
func (m *Manager) StartExtra(name, bin, path string) error {
	m.StopExtra(name)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	out, err := sysbin.Hide(exec.CommandContext(ctx, bin, "check", "-c", path)).CombinedOutput()
	cancel()
	if err != nil {
		return fmt.Errorf("%s config invalid: %s", name, strings.TrimSpace(string(out)))
	}
	e := &extra{}
	var c context.Context
	c, e.cancel = context.WithCancel(context.Background())
	m.mu.Lock()
	m.extras[name] = e
	m.mu.Unlock()
	e.wg.Add(1)
	go m.keep(c, &e.wg, name, bin, path)
	return nil
}

func (m *Manager) StopExtra(name string) {
	m.mu.Lock()
	e := m.extras[name]
	delete(m.extras, name)
	m.mu.Unlock()
	if e != nil {
		e.cancel()
		e.wg.Wait()
	}
}

func (m *Manager) keep(ctx context.Context, wg *sync.WaitGroup, core, bin, path string) {
	defer wg.Done()
	backoff := time.Second
	for ctx.Err() == nil {
		t0 := time.Now()
		cmd := sysbin.Hide(exec.Command(bin, "run", "-c", path))
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			m.Log(fmt.Sprintf("core %s failed to start: %v", core, err))
		} else {
			bindToUs(cmd)
			m.mu.Lock()
			m.pids[core] = cmd.Process.Pid
			m.writePids()
			delete(m.exits, core)
			n := len(m.items[core])
			m.mu.Unlock()
			m.Log(fmt.Sprintf("core %s started pid %d with %d variants", core, cmd.Process.Pid, n))
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
				if len(lines) > 2 {
					lines = lines[len(lines)-2:]
				}
				m.mu.Lock()
				delete(m.pids, core)
				m.writePids()
				m.exits[core] = fmt.Sprint(err)
				m.mu.Unlock()
				m.Log(fmt.Sprintf("core %s exited (%v): %s", core, err, strings.Join(lines, " | ")))
			case <-ctx.Done():
				stopProcess(cmd)
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					cmd.Process.Kill()
					<-done
				}
				m.mu.Lock()
				delete(m.pids, core)
				m.writePids()
				m.mu.Unlock()
				return
			}
		}
		if time.Since(t0) > time.Minute {
			backoff = time.Second
		} else if backoff < 30*time.Second {
			backoff *= 2
		}
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return
		}
	}
}

func (m *Manager) Stop() {
	m.mu.Lock()
	c := m.cancel
	m.cancel = nil
	m.mu.Unlock()
	if c != nil {
		c()
	}
	m.wg.Wait()
}

func (m *Manager) Restart(vs []bundle.Variant) ([]*selector.Variant, error) {
	m.Stop()
	out := m.Assign(vs)
	return out, m.Start()
}

// Status: core -> pid or last exit.
func (m *Manager) Status() map[string]interface{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := map[string]interface{}{}
	for name := range m.extras {
		if pid, ok := m.pids[name]; ok {
			st[name] = pid
		} else if e, ok := m.exits[name]; ok {
			st[name] = "exit: " + e
		} else {
			st[name] = "starting"
		}
	}
	for _, c := range order {
		if m.Bins[c] == "" {
			st[c] = "not installed"
		} else if pid, ok := m.pids[c]; ok {
			st[c] = pid
		} else if e, ok := m.exits[c]; ok {
			st[c] = "exit: " + e
		} else if len(m.items[c]) == 0 {
			st[c] = "unused"
		}
	}
	return st
}
