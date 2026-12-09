// Package tunhelper: whole-computer mode on macOS without running the app as root.
//
// A small root service (the app's own binary in helper mode, installed once as a LaunchDaemon after the
// administrator password) runs only sing-box in TUN mode. It takes three requests over a Unix socket that only
// the installing user can open: start (the app's local proxy port and the server addresses to keep out of the
// tunnel), stop, and version. The sing-box config is built here, never taken from the app, so the socket gives
// nothing beyond "send this computer's traffic into my local proxy". TUN lives only as long as the connection
// that started it: if the app quits or crashes, the tunnel goes away and the internet keeps working.
package tunhelper

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"tunnelapp/internal/sysbin"
	"tunnelapp/internal/sysproxy"
	"tunnelapp/internal/tun"
)

const Socket = "/var/run/vdtun-helper.sock"

type request struct {
	Op   string   `json:"op"`
	Port int      `json:"port,omitempty"`
	IPs  []string `json:"ips,omitempty"`
	VPN  []string `json:"vpn,omitempty"` // domains through the tunnel although Russian (the app's list, protocol 2)
	DNS  string   `json:"dns,omitempty"` // our resolver "ip:port" (0.3.9; older helpers ignore it and keep DoH)
	// 0.3.9, from the profile; absent (older apps) = the helper's built-in defaults
	RU    []string `json:"ru,omitempty"`    // Russian suffixes that go direct
	GeoIP string   `json:"geoip,omitempty"` // GeoIP-RU rule set URL
}

type reply struct {
	OK      bool   `json:"ok,omitempty"`
	Error   string `json:"error,omitempty"`
	Version string `json:"version,omitempty"`
	Running bool   `json:"running,omitempty"`
}

// Server runs sing-box for one client connection at a time.
type Server struct {
	UID     int    // the only user (besides root) allowed to connect
	SingBox string // root-owned sing-box binary
	Dir     string // root-owned work folder (config, rule-set cache)
	Version string // reported to the app: a different app build reinstalls the helper
	Log     func(string)

	mu    sync.Mutex
	cmd   *exec.Cmd
	owner net.Conn // the connection that started the running tunnel
}

func (s *Server) logf(f string, a ...interface{}) {
	if s.Log != nil {
		s.Log(fmt.Sprintf(f, a...))
	}
}

// Listen makes the socket, readable and writable by the user only.
func (s *Server) Listen(path string) (net.Listener, error) {
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(path, s.UID, -1); err != nil {
			ln.Close()
			return nil, err
		}
	}
	return ln, nil
}

func (s *Server) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		if uid, err := peerUID(c); err != nil || (uid != s.UID && uid != 0) {
			s.logf("refused a connection (uid %d, %v)", uid, err)
			c.Close()
			continue
		}
		go s.handle(c)
	}
}

func (s *Server) handle(c net.Conn) {
	defer func() {
		c.Close()
		s.mu.Lock()
		if s.owner == c { // the app went away: so does the tunnel
			s.stopLocked()
			s.logf("client gone: tunnel stopped")
		}
		s.mu.Unlock()
	}()
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	enc := json.NewEncoder(c)
	for sc.Scan() {
		var r request
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			enc.Encode(reply{Error: "bad request"})
			return
		}
		switch r.Op {
		case "version":
			enc.Encode(reply{OK: true, Version: s.Version})
		case "start":
			if err := s.start(c, r); err != nil {
				enc.Encode(reply{Error: err.Error()})
			} else {
				enc.Encode(reply{OK: true})
			}
		case "stop":
			s.mu.Lock()
			if s.owner == c || s.owner == nil {
				s.stopLocked()
			}
			s.mu.Unlock()
			enc.Encode(reply{OK: true})
		case "status":
			s.mu.Lock()
			run := s.cmd != nil && s.owner == c
			s.mu.Unlock()
			enc.Encode(reply{OK: true, Running: run})
		default:
			enc.Encode(reply{Error: "unknown request"})
		}
	}
}

func (s *Server) start(c net.Conn, r request) error {
	if r.Port < 1 || r.Port > 65535 {
		return errors.New("bad port")
	}
	if len(r.IPs) > 256 {
		return errors.New("too many addresses")
	}
	var ips []string
	for _, x := range r.IPs {
		a, err := netip.ParseAddr(x)
		if err != nil {
			return fmt.Errorf("bad address %q", x)
		}
		ips = append(ips, a.String())
	}
	if len(r.VPN) > 64 {
		return errors.New("too many domains")
	}
	for _, d := range r.VPN {
		if !sysproxy.ValidDomain(d) {
			return fmt.Errorf("bad domain %q", d)
		}
	}
	if r.DNS != "" && !sysproxy.ValidDNS(r.DNS) {
		return fmt.Errorf("bad DNS server %q", r.DNS)
	}
	ru := sysproxy.DefaultRUDomains
	if len(r.RU) > 0 {
		if len(r.RU) > sysproxy.MaxRUDomains {
			return errors.New("too many Russian zones")
		}
		for _, d := range r.RU {
			if !sysproxy.ValidDomain(d) {
				return fmt.Errorf("bad zone %q", d)
			}
		}
		ru = r.RU
	}
	if r.GeoIP != "" && !sysproxy.ValidURL(r.GeoIP) {
		return fmt.Errorf("bad GeoIP URL %q", r.GeoIP)
	}
	cfg, err := tun.Config(tun.Options{Mixed: fmt.Sprintf("127.0.0.1:%d", r.Port), ServerIPs: ips,
		RUDomains: ru, VPNDomains: r.VPN, DNS: r.DNS, GeoIPURL: r.GeoIP, RuleSetDir: s.Dir})
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(cfg, "", " ")
	p := filepath.Join(s.Dir, "tun.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return err
	}
	if out, err := sysbin.Hide(exec.Command(s.SingBox, "check", "-c", p)).CombinedOutput(); err != nil {
		return fmt.Errorf("sing-box check: %v %s", err, short(out))
	}
	s.mu.Lock()
	s.stopLocked()
	cmd := sysbin.Hide(exec.Command(s.SingBox, "run", "-c", p))
	cmd.Dir = s.Dir
	if err := cmd.Start(); err != nil {
		s.mu.Unlock()
		return err
	}
	s.cmd, s.owner = cmd, c
	s.mu.Unlock()
	go func() {
		err := cmd.Wait()
		s.mu.Lock()
		if s.cmd == cmd {
			s.cmd = nil
			s.logf("sing-box ended: %v", err)
		}
		s.mu.Unlock()
	}()
	// it fails at once on a bad setup (TUN device, routes): report that instead of "ok"
	time.Sleep(700 * time.Millisecond)
	s.mu.Lock()
	alive := s.cmd == cmd
	s.mu.Unlock()
	if !alive {
		return errors.New("sing-box stopped right after start")
	}
	s.logf("tunnel started: proxy port %d, %d server addresses", r.Port, len(ips))
	return nil
}

func (s *Server) stopLocked() {
	if s.cmd != nil && s.cmd.Process != nil {
		s.cmd.Process.Signal(os.Interrupt) // sing-box removes its routes on a clean exit
		cmd := s.cmd
		go func() {
			time.Sleep(3 * time.Second)
			cmd.Process.Kill()
		}()
	}
	s.cmd, s.owner = nil, nil
}

func short(b []byte) string {
	if len(b) > 300 {
		b = b[:300]
	}
	return string(b)
}

// Client: the app's side. One client holds the tunnel; closing it stops the tunnel.
type Client struct {
	mu   sync.Mutex
	path string
	c    net.Conn
	sc   *bufio.Scanner
}

func NewClient(path string) *Client { return &Client{path: path} }

func (cl *Client) call(r request) (reply, error) {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	if cl.c == nil {
		c, err := net.DialTimeout("unix", cl.path, 2*time.Second)
		if err != nil {
			return reply{}, err
		}
		cl.c, cl.sc = c, bufio.NewScanner(c)
	}
	b, _ := json.Marshal(r)
	cl.c.SetDeadline(time.Now().Add(20 * time.Second))
	defer cl.c.SetDeadline(time.Time{})
	if _, err := cl.c.Write(append(b, '\n')); err != nil {
		cl.dropLocked()
		return reply{}, err
	}
	if !cl.sc.Scan() {
		cl.dropLocked()
		return reply{}, errors.New("helper closed the connection")
	}
	var out reply
	if err := json.Unmarshal(cl.sc.Bytes(), &out); err != nil {
		return reply{}, err
	}
	if out.Error != "" {
		return out, errors.New(out.Error)
	}
	return out, nil
}

func (cl *Client) dropLocked() {
	if cl.c != nil {
		cl.c.Close()
	}
	cl.c, cl.sc = nil, nil
}

// Version of the installed helper ("" and an error when it is not installed or not reachable).
func (cl *Client) Version() (string, error) {
	r, err := cl.call(request{Op: "version"})
	return r.Version, err
}

// Start sends the computer's traffic to the local proxy at port, keeping ips out of the tunnel.
func (cl *Client) Start(port int, ips []string) error {
	_, err := cl.call(request{Op: "start", Port: port, IPs: ips, VPN: sysproxy.VPNDomains(), DNS: sysproxy.DNS(),
		RU: sysproxy.RUDomains(), GeoIP: sysproxy.GeoIPURL()})
	return err
}

// Stop ends the tunnel (closing the connection does too).
func (cl *Client) Stop() {
	cl.call(request{Op: "stop"})
	cl.mu.Lock()
	cl.dropLocked()
	cl.mu.Unlock()
}
