// Package app wires bundle, cores, selector and front together, with the background loops
// (network watch, probes, saving, tactics refresh) and the local status page.
package app

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tunnelapp/internal/bundle"
	"tunnelapp/internal/cores"
	"tunnelapp/internal/front"
	"tunnelapp/internal/netid"
	"tunnelapp/internal/profile"
	"tunnelapp/internal/selector"
	"tunnelapp/internal/sysbin"
	"tunnelapp/internal/sysproxy"
	"tunnelapp/internal/tun"
)

type Config struct {
	Bundle      string // optional bundle given on the command line
	PubKey      ed25519.PublicKey
	Listen      string
	Status      string
	StateDir    string
	SingBox     string
	Xray        string
	BasePort    int
	AllowDirect bool
	External    bool   // the traffic comes from outside (Android's VpnService): in use while it runs
	Mode        string // "off" (apps use the port themselves), "proxy" (system proxy), "tun" (whole computer)
}

const (
	ModeOff   = "off"
	ModeProxy = "proxy"
	ModeTUN   = "tun"
)

type App struct {
	Helper TUNHelper // set before Start (macOS): whole-computer mode without running the app as root
	cfg    Config
	dir    string
	bpath  string

	mu       sync.Mutex
	payload  *bundle.Payload
	variants []*selector.Variant
	src      *profile.Source // the user's profile link (nil for a bundle given as a file)

	nid, label atomic.Value
	Sel        *selector.Selector
	Cores      *cores.Manager
	Front      *front.Front
	tel        *telemetry
	rep        *reportAgg

	lang        atomic.Value // "en" / "ru": the status page follows the app's language
	modeMu      sync.Mutex
	mode        string
	proxyMode   atomic.Bool // system proxy mode: the local proxy sends Russian sites direct
	lastRefresh atomic.Int64
	started     time.Time
	ln, stLn    net.Listener
	cancel      context.CancelFunc
	ctx         context.Context // set by Start, cancelled by Stop
	wg          sync.WaitGroup
	dt          directTest
	guard       directGuard
	boost       boost
	away        away
}

// Logf writes one log line; line breaks in the values (from a server or a link) cannot forge extra lines.
func Logf(format string, a ...interface{}) { log.Print(oneLine.Replace(fmt.Sprintf(format, a...))) }

var oneLine = strings.NewReplacer("\n", " ", "\r", " ")

func New(cfg Config) (*App, error) {
	dir := cfg.StateDir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	a := &App{cfg: cfg, dir: dir, bpath: filepath.Join(dir, "bundle.json"), started: time.Now()}
	p, err := a.loadBundle()
	if err != nil {
		return nil, err
	}
	a.payload = p
	applySettings(p)
	a.src, _ = profile.Load(dir)
	if p.Expired() || !p.Active() {
		a.lastRefresh.Store(0) // ask for a fresh one at the first save tick
	}
	pol := selector.DefaultPolicy()
	pol.Apply(p.Policy)
	pol.AllowDirect = cfg.AllowDirect // the user's choice, never the bundle's
	pol.Clamp()
	a.boost.kick = make(chan struct{}, 1)
	a.tel = &telemetry{path: filepath.Join(dir, "telemetry.jsonl")}
	a.rep = newReportAgg()
	a.tel.on = func(ev front.Event) {
		if ok, _ := ev["ok"].(bool); ok || !a.Away() { // without a network failures are not the paths' fault
			a.rep.add(a.NetID(), ev)
		}
	}
	a.Cores = cores.New(dir, cfg.SingBox, cfg.Xray, cfg.BasePort, func(s string) { Logf("%s", s) })
	a.variants = a.Cores.Assign(p.Variants)
	if len(a.variants) == 0 && p.Active() {
		return nil, fmt.Errorf("no usable variants: sing-box=%q xray=%q", a.Cores.Bins["singbox"], a.Cores.Bins["xray"])
	}
	a.Sel = selector.New(a.variants, pol, filepath.Join(dir, "state.json"))
	nid, label := netid.Current()
	a.nid.Store(nid)
	a.label.Store(label)
	a.Sel.Touch(nid, label)
	a.Front = &front.Front{Sel: a.Sel, NetID: a.NetID, Log: func(s string) { Logf("%s", s) }, Emit: a.onFrontEvent, Tries: a.tries,
		Direct: func(host string) bool { return a.proxyMode.Load() && sysproxy.IsRU(host) }}
	return a, nil
}

func (a *App) NetID() string    { return a.nid.Load().(string) }
func (a *App) NetLabel() string { return a.label.Load().(string) }

// loadBundle: the newest valid bundle among the one we keep and the one given (anti-rollback).
func (a *App) loadBundle() (*bundle.Payload, error) {
	var best *bundle.Payload
	var bestRaw []byte
	for _, p := range []string{a.bpath, a.cfg.Bundle} {
		if p == "" {
			continue
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		pl, err := bundle.VerifyAllowExpired(raw, a.cfg.PubKey)
		if err != nil {
			Logf("bundle %s rejected: %v", p, err)
			continue
		}
		if pl.Expired() {
			Logf("bundle %s v%d is expired: using it until a fresh one is fetched", p, pl.Version)
		}
		if best == nil || pl.Version > best.Version {
			best, bestRaw = pl, raw
		}
	}
	if best == nil {
		return nil, ErrNoProfile
	}
	if best.Status == bundle.StatusRevoked {
		return nil, ErrNoProfile // kept on disk anyway: an older bundle shipped with the app must not come back
	}
	if err := os.WriteFile(a.bpath, bestRaw, 0o600); err != nil {
		return nil, err
	}
	best.Variants = usable(best.Variants, runtime.GOOS)
	Logf("bundle v%d for %s: %d variants", best.Version, best.User, len(best.Variants))
	return best, nil
}

// ErrNoProfile: nothing to run with yet; the user has to add a profile link.
var ErrNoProfile = errors.New("no profile")

// Import fetches the profile behind a link (through via when given - a running tunnel - then directly), checks
// it and keeps it with the link. A profile for the same user must not be older than the one already kept.
func Import(stateDir string, pk ed25519.PublicKey, link string, via *url.URL) (*bundle.Payload, error) {
	l, err := profile.Parse(link)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	vias := []*url.URL{nil}
	if via != nil {
		vias = []*url.URL{via, nil}
	}
	var raw []byte
	var etag string
	for _, v := range vias {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		raw, etag, err = profile.Fetch(ctx, l, v, "")
		cancel()
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	pl, err := bundle.Verify(raw, pk)
	if err != nil {
		return nil, err
	}
	if !pl.Active() {
		return nil, fmt.Errorf("profile is %s", pl.Status)
	}
	bp := filepath.Join(stateDir, "bundle.json")
	if old, err := os.ReadFile(bp); err == nil {
		if op, err := bundle.VerifyAllowExpired(old, pk); err == nil && op.User == pl.User && op.Version > pl.Version {
			return nil, fmt.Errorf("profile v%d is older than v%d in use", pl.Version, op.Version)
		}
	}
	if err := os.WriteFile(bp, raw, 0o600); err != nil {
		return nil, err
	}
	if err := profile.Save(stateDir, &profile.Source{Link: l, ETag: etag}); err != nil {
		return nil, err
	}
	Logf("profile added: %s v%d, %d variants", pl.User, pl.Version, len(pl.Variants))
	return pl, nil
}

// ---- lifecycle

func (a *App) Start() error {
	a.Cores.KillStale()
	if err := a.Cores.Start(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", a.cfg.Listen)
	if err != nil {
		a.Cores.Stop()
		return err
	}
	a.ln = ln
	go a.Front.Serve(ln)
	if a.cfg.Status != "" {
		if st, err := net.Listen("tcp", a.cfg.Status); err == nil {
			a.stLn = st
			srv := &http.Server{Handler: a.statusMux(), ReadHeaderTimeout: 5 * time.Second,
				ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
			go srv.Serve(st)
		} else {
			Logf("status page disabled: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel, a.ctx = cancel, ctx
	a.loadDirectReports()
	a.setCarriers(a.payload.Variants)
	for _, f := range []func(context.Context){a.watchNetwork, a.probeLoop, a.saveLoop, a.guardLoop, a.reportLoop, a.boostLoop} {
		a.wg.Add(1)
		go func(f func(context.Context)) { defer a.wg.Done(); f(ctx) }(f)
	}
	Logf("proxy (SOCKS5 + HTTP) on %s, status http://%s/, network %s (%s)", a.cfg.Listen, a.cfg.Status,
		a.NetLabel(), a.NetID())
	// a crash last time may have left the system proxy pointing at us
	if err := sysproxy.Restore(a.proxySaved()); err != nil {
		Logf("restoring previous system proxy: %v", err)
	}
	a.mode = ModeOff
	if a.cfg.Mode != "" && a.cfg.Mode != ModeOff {
		if err := a.SetMode(a.cfg.Mode); err != nil {
			Logf("mode %s: %v", a.cfg.Mode, err)
			return err
		}
	}
	return nil
}

// SetAllowDirect: the user's switch for direct paths to the foreign exit. On: used automatically in networks where
// a check finds them working (and dropped again when they break); off: never.
func (a *App) SetAllowDirect(on bool) {
	p := a.Sel.P()
	p.AllowDirect = on
	defer a.kickBoost()
	defer a.kickDirectCheck() // turned on where they were found broken: see whether they work now
	a.Sel.SetPolicy(p)
	Logf("direct paths: %v", on)
	if on {
		go a.probeAll(context.Background(), true)
	}
}

func (a *App) AllowDirect() bool { return a.Sel.P().AllowDirect }

// HealthyPaths: top-tier paths (allowed, not cooling, not demoted) that worked in this network recently.
// A path nobody has tried yet does not count: the menu must not say "working" before anything worked.
func (a *App) HealthyPaths() int {
	recent := int(2 * a.Sel.P().ProbeEvery.Seconds())
	n := 0
	for _, r := range a.Sel.Snapshot(a.NetID()).Variants {
		v := a.Sel.Variant(r.ID)
		if v == nil || v.Has("boost") {
			continue // "working" must not depend on the extra
		}
		if r.Allowed && (r.Tier == 0 || r.Tier == 1 && v.Has("reserve")) && !r.Cooling && r.OKAgeS >= 0 && r.OKAgeS <= recent {
			n++
		}
	}
	return n
}

func (a *App) Dir() string { return a.dir }

func (a *App) StatusURL() string { return "http://" + a.cfg.Status + "/" }

func (a *App) proxySaved() string { return filepath.Join(a.dir, "sysproxy-previous.json") }

func (a *App) bundleExpired() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.payload.Expired()
}

func (a *App) SetLang(l string) { a.lang.Store(l) }

func (a *App) Lang() string {
	if l, ok := a.lang.Load().(string); ok {
		return l
	}
	return "en"
}

func (a *App) Mode() string {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	return a.mode
}

// TUNHelper: whole-computer mode through a root helper (macOS) when the app itself runs without rights.
type TUNHelper interface {
	Ready() (bool, string) // installed and of this build; else an i18n key (need_helper, update_helper)
	Start(port int, ips []string) error
	Stop()
}

// CanTUN: whole-computer mode needs sing-box and administrator rights (or the helper). The reason is an i18n key.
func (a *App) CanTUN() (bool, string) {
	if a.Cores.Bins["singbox"] == "" {
		return false, "no_singbox"
	}
	if sysbin.Elevated() {
		return true, ""
	}
	if a.Helper != nil {
		return a.Helper.Ready()
	}
	return false, "need_admin"
}

func (a *App) viaHelper() bool { return !sysbin.Elevated() && a.Helper != nil }

// SetMode switches between off / system proxy / TUN, undoing the previous mode first.
func (a *App) SetMode(m string) error {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	if m == a.mode {
		return nil
	}
	switch a.mode {
	case ModeProxy:
		if err := sysproxy.Restore(a.proxySaved()); err != nil {
			Logf("system proxy restore: %v", err)
		}
	case ModeTUN:
		if a.viaHelper() {
			a.Helper.Stop()
		} else {
			a.Cores.StopExtra("tun")
		}
	}
	a.mode = ModeOff
	a.proxyMode.Store(false)
	switch m {
	case ModeProxy:
		if err := sysproxy.Set(a.proxySaved(), a.cfg.Listen); err != nil {
			sysproxy.Restore(a.proxySaved())
			return err
		}
	case ModeTUN:
		if ok, why := a.CanTUN(); !ok {
			return fmt.Errorf("TUN: %s", why)
		}
		a.mu.Lock()
		ips := tun.ServerIPs(a.payload.Variants)
		a.mu.Unlock()
		if a.viaHelper() {
			_, ps, _ := net.SplitHostPort(a.cfg.Listen)
			port, _ := strconv.Atoi(ps)
			if err := a.Helper.Start(port, ips); err != nil {
				return fmt.Errorf("TUN: %v", err)
			}
			break
		}
		cfg, err := tun.Config(tun.Options{Mixed: a.cfg.Listen, ServerIPs: ips, RUDomains: sysproxy.RUDomains(),
			VPNDomains: sysproxy.VPNDomains(), DNS: sysproxy.DNS(), GeoIPURL: sysproxy.GeoIPURL(), RuleSetDir: a.dir})
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(cfg, "", " ")
		p := filepath.Join(a.dir, "tun.json")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			return err
		}
		if err := a.Cores.StartExtra("tun", a.Cores.Bins["singbox"], p); err != nil {
			return err
		}
	case ModeOff:
	default:
		return fmt.Errorf("unknown mode %q", m)
	}
	a.mode = m
	a.proxyMode.Store(m == ModeProxy)
	Logf("mode: %s", m)
	a.kickBoost()
	a.tel.emit(front.Event{"ev": "mode", "mode": m})
	return nil
}

func (a *App) Stop() {
	a.SetMode(ModeOff)
	if a.cancel != nil {
		a.away.mu.Lock() // nothing new starts to wait for the network after this
		a.cancel()
		a.away.mu.Unlock()
	}
	if a.ln != nil {
		a.ln.Close()
	}
	if a.stLn != nil {
		a.stLn.Close()
	}
	a.wg.Wait()
	a.closeCarriers()
	a.Sel.Save()
	a.Cores.Stop()
	Logf("stopped")
}

// ---- background loops

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-time.After(d):
		return true
	case <-ctx.Done():
		return false
	}
}

// watchNetwork: a full look every 10 s (on a computer it runs system tools), and at once when our own address on the way
// out or the id given by the platform changes.
func (a *App) watchNetwork(ctx context.Context) {
	addr, given, looked := outAddr(a.outProbe()), netid.Given(), time.Now()
	a.away.tick.Store(time.Now().UnixMilli())
	none := 0
	for sleep(ctx, time.Second) {
		a.noticeSleep()
		x, g := outAddr(a.outProbe()), netid.Given()
		if x != "" {
			none = 0
		} else if none++; none == 2 {
			a.goAway("no address")
		}
		moved := x != addr || g != given
		if !moved && time.Since(looked) < 10*time.Second {
			continue
		}
		addr, given, looked = x, g, time.Now()
		nid, label := netid.Current()
		if nid == a.NetID() {
			if moved && x != "" { // the same network, but the old connections are gone
				a.renewCarriers()
				a.kickBoost()
			}
			continue
		}
		known := a.Sel.Touch(nid, label)
		what := "new network"
		if known {
			what = "known network, using what worked here"
		}
		Logf("network changed: %s -> %s (%s); %s", a.NetLabel(), label, nid, what)
		a.nid.Store(nid)
		a.label.Store(label)
		a.tel.emit(front.Event{"ev": "network", "net": nid})
		a.renewCarriers()
		go a.probeAll(ctx, true)
		a.kickDirectCheck()
	}
}

// outProbe: an address whose route is never ours (the servers are left out of the whole-computer mode)
func (a *App) outProbe() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, v := range a.payload.Variants {
		if v.Via != nil {
			return v.Via.Addr
		}
	}
	return "1.1.1.1:53"
}

// probeOne checks a path. A failure is only returned: whether it is the path's fault is decided after the whole round.
func (a *App) probeOne(v *selector.Variant) bool {
	proxy, _ := url.Parse(fmt.Sprintf("socks5h://127.0.0.1:%d", v.Port))
	tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	var ttfb time.Duration
	t0 := time.Now()
	req, _ := http.NewRequest("GET", sysproxy.CheckURL(), nil)
	req = req.WithContext(httptrace.WithClientTrace(req.Context(),
		&httptrace.ClientTrace{GotFirstResponseByte: func() { ttfb = time.Since(t0) }}))
	resp, err := cl.Do(req)
	ok := err == nil && resp.StatusCode == 204
	if resp != nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	if ok {
		a.Sel.Success(a.NetID(), v.ID, ttfb)
		a.tel.emit(front.Event{"ev": "probe", "v": v.ID, "ok": true, "ttfb_ms": ttfb.Milliseconds()})
	}
	return ok
}

func (a *App) probeAll(ctx context.Context, force bool) {
	if a.Away() {
		return // checked when the network is back
	}
	nid, times := a.NetID(), a.away.times.Load()
	todo := a.Sel.NeedsProbe(nid, force)
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failed []string
	for _, v := range todo {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(v *selector.Variant) {
			defer wg.Done()
			defer func() { <-sem }()
			if !a.probeOne(v) {
				mu.Lock()
				failed = append(failed, v.ID)
				mu.Unlock()
			}
		}(v)
	}
	wg.Wait()
	a.noticeSleep()
	if len(failed) > 0 && (a.away.times.Load() != times || a.NetID() != nid || len(failed) == len(todo) && a.suspect(ctx)) {
		return // slept, no network or another one: the failures say nothing about the paths
	}
	for _, id := range failed {
		a.Sel.Failure(nid, id, 0.5)
		a.tel.emit(front.Event{"ev": "probe", "v": id, "ok": false, "ttfb_ms": int64(0)})
	}
	if a.Sel.Exhausted(a.NetID()) {
		Logf("all variants failing in this network: asking for new tactics")
		a.tel.emit(front.Event{"ev": "exhausted"})
		a.refresh("exhausted")
	}
}

func (a *App) probeLoop(ctx context.Context) {
	if !sleep(ctx, 3*time.Second) {
		return
	}
	a.probeAll(ctx, true)
	for sleep(ctx, a.Sel.P().ProbeEvery/3) {
		a.probeAll(ctx, false)
	}
}

func (a *App) saveLoop(ctx context.Context) {
	for sleep(ctx, 30*time.Second) {
		a.Sel.Save()
		every := a.Sel.P().RefreshEvery
		if st, _, _ := a.Profile(); st == bundle.StatusSuspended {
			every = 15 * time.Minute // waiting to be switched back on
		}
		if time.Since(time.Unix(a.lastRefresh.Load(), 0)) > every {
			a.refresh("periodic")
		}
	}
}

// RefreshNow: the user asked for the profile to be checked now.
func (a *App) RefreshNow() {
	a.lastRefresh.Store(0)
	a.refresh("manual")
}

// refresh fetches a newer signed bundle: from the user's profile link first, then from the bundle's own sources;
// each through our own proxy first (works where the server is blocked), then directly.
func (a *App) refresh(reason string) {
	if time.Now().Unix()-a.lastRefresh.Load() < 60 {
		return
	}
	a.lastRefresh.Store(time.Now().Unix())
	a.mu.Lock()
	have, src := a.payload.Version, a.src
	var links []profile.Link
	if src != nil {
		links = append(links, src.Link)
	}
	for _, s := range a.payload.Sources {
		if l, err := profile.Parse(s); err == nil && (src == nil || l.URL != src.URL) {
			links = append(links, l)
		}
	}
	a.mu.Unlock()
	self, _ := url.Parse("socks5h://" + a.cfg.Listen)
	for i, l := range links {
		etag := ""
		if i == 0 && src != nil {
			etag = src.ETag
		}
		for _, via := range []*url.URL{self, nil} {
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			raw, newTag, err := profile.Fetch(ctx, l, via, etag)
			cancel()
			if errors.Is(err, profile.ErrNotModified) {
				Logf("refresh (%s): profile unchanged (v%d)", reason, have)
				return
			}
			if err != nil {
				continue
			}
			pl, err := bundle.Verify(raw, a.cfg.PubKey)
			if err != nil {
				Logf("refresh: bundle from source rejected: %v", err)
				continue
			}
			if i == 0 && src != nil && newTag != "" {
				a.mu.Lock()
				a.src.ETag = newTag
				profile.Save(a.dir, a.src)
				a.mu.Unlock()
			}
			if pl.Version <= have {
				Logf("refresh (%s): no newer bundle (have v%d)", reason, have)
				return
			}
			if err := a.apply(pl, raw); err != nil {
				Logf("refresh (%s): v%d not applied: %v", reason, pl.Version, err)
				return
			}
			Logf("refresh (%s): now bundle v%d (%s), %d variants", reason, pl.Version, pl.Status, len(pl.Variants))
			a.tel.emit(front.Event{"ev": "bundle", "version": pl.Version, "reason": reason})
			return
		}
	}
}

func (a *App) apply(pl *bundle.Payload, raw []byte) error {
	pl.Variants = usable(pl.Variants, runtime.GOOS)
	vs, err := a.Cores.Restart(pl.Variants)
	if err != nil {
		// the new set does not validate: go back to the old one
		a.mu.Lock()
		old := a.payload.Variants
		a.mu.Unlock()
		a.Cores.Restart(old)
		return err
	}
	if err := os.WriteFile(a.bpath, raw, 0o600); err != nil {
		return err
	}
	if pl.Status == bundle.StatusRevoked {
		// the bundle stays (anti-rollback); the link goes: there is nothing more to ask for
		profile.Remove(a.dir)
		a.mu.Lock()
		a.src = nil
		a.mu.Unlock()
	}
	pol := selector.DefaultPolicy()
	pol.Apply(pl.Policy)
	pol.AllowDirect = a.AllowDirect() // the user's choice survives a new bundle
	pol.Clamp()
	a.Sel.SetPolicy(pol)
	a.Sel.SetVariants(vs)
	a.mu.Lock()
	a.payload, a.variants = pl, vs
	a.mu.Unlock()
	a.setCarriers(pl.Variants)
	if applySettings(pl) {
		if a.Mode() == ModeTUN { // the TUN config carries these settings: start it again with the new ones
			go func() {
				if err := a.SetMode(ModeOff); err == nil {
					if err := a.SetMode(ModeTUN); err != nil {
						Logf("TUN restart: %v", err)
					}
				}
			}()
		}
	}
	return nil
}

// UpdateLinks: where the profile comes from, the saved link first; that server also serves new app versions.
func (a *App) UpdateLinks() []profile.Link {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []profile.Link
	if a.src != nil {
		out = append(out, a.src.Link)
	}
	for _, s := range a.payload.Sources {
		if l, err := profile.Parse(s); err == nil && (a.src == nil || l.URL != a.src.URL) {
			out = append(out, l)
		}
	}
	return out
}

// ---- status

// Profile: status ("active", "suspended", "revoked"), user and the message for the user in the app's language.
func (a *App) Profile() (status, user, notice string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	status = a.payload.Status
	if status == "" {
		status = bundle.StatusActive
	}
	n := a.payload.Notice
	notice = n[a.Lang()]
	if notice == "" {
		notice = n["en"]
	}
	if notice == "" {
		notice = n["ru"]
	}
	return status, a.payload.User, notice
}

func (a *App) Status() map[string]interface{} {
	a.mu.Lock()
	ver := a.payload.Version
	a.mu.Unlock()
	pst, user, notice := a.Profile()
	q := a.Sel.Snapshot(a.NetID())
	// same top-level shape as the Python trial controller, so tests/trial.py drives both
	return map[string]interface{}{
		"bundle": ver, "user": user, "profile": pst, "notice": notice, "uptime_s": int(time.Since(a.started).Seconds()),
		"allow_direct": a.AllowDirect(), "direct_state": a.DirectState(), "boost": a.Boost(), "listen": a.cfg.Listen, "mode": a.Mode(), "lang": a.Lang(), "bundle_expired": a.bundleExpired(),
		"cores": a.Cores.Status(),
		"front": map[string]int64{"active": a.Front.Active.Load(), "total": a.Front.Total.Load(),
			"failed": a.Front.Failed.Load(), "freezes_closed": a.Front.Freezes.Load(),
			"down": a.Front.Down.Load(), "up": a.Front.Up.Load()},
		"network": q.Network, "label": q.Label, "threshold_network": q.Threshold,
		"freezes": q.Freezes, "variants": q.Variants,
	}
}

// localOnly refuses requests whose Host is not our loopback address: a web page that rebinds its DNS name to
// 127.0.0.1 would otherwise read the status (network name, paths) through the victim's browser.
func localOnly(addr string, h http.Handler) http.Handler {
	_, port, _ := net.SplitHostPort(addr)
	ok := map[string]bool{"127.0.0.1:" + port: true, "localhost:" + port: true, "[::1]:" + port: true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ok[strings.ToLower(r.Host)] {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy",
			"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (a *App) statusMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		e := json.NewEncoder(w)
		e.SetIndent("", " ")
		e.Encode(a.Status())
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, statusHTML)
	})
	return localOnly(a.cfg.Status, mux)
}

// ---- telemetry: local, anonymous (no hostnames)

type telemetry struct {
	mu   sync.Mutex
	path string
	on   func(front.Event) // the anonymous summary counts what it needs
}

func (t *telemetry) emit(ev front.Event) {
	if t.on != nil {
		t.on(ev)
	}
	ev["t"] = float64(time.Now().UnixMilli()/100) / 10
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if st, err := os.Stat(t.path); err == nil && st.Size() > 5_000_000 {
		os.Rename(t.path, t.path+".1")
	}
	f, err := os.OpenFile(t.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	f.Write(append(b, '\n'))
	f.Close()
}

// applySettings puts the profile's settings in force (each falls back to its built-in default when absent) and
// reports whether one that the TUN config carries changed.
func applySettings(p *bundle.Payload) bool {
	tunChanged := false
	if sysproxy.SetVPNDomains(p.VPNDomains) {
		Logf("sites through the VPN: %d", len(sysproxy.VPNDomains()))
		tunChanged = true
	}
	if sysproxy.SetDNS(p.DNS) {
		d := sysproxy.DNS()
		if d == "" {
			d = "DoH 1.1.1.1"
		}
		Logf("DNS through the tunnel: %s", d)
		tunChanged = true
	}
	if sysproxy.SetRUDomains(p.RUDomains) {
		Logf("Russian zones (direct): %d", len(sysproxy.RUDomains()))
		tunChanged = true
	}
	if sysproxy.SetGeoIPURL(p.GeoIPURL) {
		Logf("GeoIP rule set: %s", sysproxy.GeoIPURL())
		tunChanged = true
	}
	if sysproxy.SetDirectDNS(p.DirectDNS) {
		Logf("direct DNS for Russian names: %s", sysproxy.DirectDNS())
	}
	if sysproxy.SetCheckURL(p.CheckURL) {
		Logf("path check: %s", sysproxy.CheckURL())
	}
	if sysproxy.SetSpeedURL(p.SpeedURL) {
		Logf("speed check: %s", map[bool]string{true: sysproxy.SpeedTemplate(), false: "built in"}[sysproxy.SpeedTemplate() != ""])
	}
	return tunChanged
}

// speedURL: the profile's download template for this many bytes, or the app's own URL.
func speedURL(def string, size int64) string {
	if t := sysproxy.SpeedTemplate(); t != "" {
		return strings.ReplaceAll(t, "{bytes}", strconv.FormatInt(size, 10))
	}
	return def
}
