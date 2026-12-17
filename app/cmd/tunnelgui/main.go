// VD-TUN desktop app: one executable (the cores are built in, see extract.go) with an app window (ui.go) and a
// tray icon (macOS menu bar, Windows notification area) that keeps it running when the window is closed.
//
// Window (English / Russian): connect / disconnect, state, network, profile and the administrator's message;
// add or change the profile by pasting its link; settings: system proxy or whole computer (TUN), direct paths to
// Italy (off by default), language, update profile, log folder; quit. Choices are kept in prefs.json.
// On Windows vdtun:// links open the app and add the profile (registered per user at every start).
//
// The app is the same for everyone: a user's paths come from their profile link (see internal/profile).
package main

import (
	"crypto/ed25519"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"fyne.io/systray"

	"tunnelapp/internal/app"
	"tunnelapp/internal/bundle"
	"tunnelapp/internal/i18n"
	"tunnelapp/internal/profile"
	"tunnelapp/internal/sysbin"
	"tunnelapp/internal/version"
)

//go:embed tactics.pub
var embeddedPub []byte

type prefs struct {
	Mode   string `json:"mode"`
	OnMode string `json:"on_mode"`          // what "Connect" turns on: proxy (default) or tun
	Direct string `json:"direct,omitempty"` // "off": never use direct paths; otherwise automatic
	Lang   string `json:"lang"`             // auto / en / ru
}

var (
	amu      sync.Mutex
	a        *app.App // the running controller; nil until a profile is there and it started
	startErr error
	dir      string
	langPref = i18n.Auto
	msgMu    sync.Mutex
	lastErr  string      // a failed action, shown until the next successful one
	opMu     sync.Mutex  // start / stop / import, one at a time
	starting atomic.Bool // the controller is being started
	cores    map[string]string
)

func onMode(p prefs) string {
	if p.OnMode == app.ModeTUN {
		return app.ModeTUN
	}
	return app.ModeProxy
}

func cur() (*app.App, error) {
	amu.Lock()
	defer amu.Unlock()
	return a, startErr
}

func setMsg(s string) {
	msgMu.Lock()
	lastErr = s
	msgMu.Unlock()
}

func msg() string {
	msgMu.Lock()
	defer msgMu.Unlock()
	return lastErr
}

func stateDir() string {
	if d := os.Getenv("VDTUN_STATE_DIR"); d != "" { // tests
		return d
	}
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "VD-TUN")
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".vd-tun")
}

func loadPrefs() prefs {
	p := prefs{Mode: app.ModeProxy, Lang: i18n.Auto}
	if b, err := os.ReadFile(filepath.Join(dir, "prefs.json")); err == nil {
		json.Unmarshal(b, &p)
	}
	return p
}

func savePrefs() {
	p := loadPrefs()
	p.Lang = langPref
	if x, _ := cur(); x != nil {
		p.Mode, p.Direct = x.Mode(), "auto"
		if !x.AllowDirect() {
			p.Direct = "off"
		}
		if p.Mode != app.ModeOff {
			p.OnMode = p.Mode
		}
	}
	writePrefs(p)
}

func writePrefs(p prefs) {
	b, _ := json.MarshalIndent(p, "", " ")
	os.WriteFile(filepath.Join(dir, "prefs.json"), b, 0o600)
}

// bundleBeside: a bundle shipped with the app (next to the binary, or in the .app Resources).
func bundleBeside() string {
	self, err := os.Executable()
	if err != nil {
		return ""
	}
	d := filepath.Dir(self)
	for _, p := range []string{filepath.Join(d, "bundle.json"), filepath.Join(d, "..", "Resources", "bundle.json")} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

var openThingHook func(string) // tests

func openThing(target string) {
	if openThingHook != nil {
		openThingHook(target)
		return
	}
	switch runtime.GOOS {
	case "darwin":
		sysbin.Command("open", target).Start()
	case "windows":
		sysbin.Command("rundll32", "url.dll,FileProtocolHandler", target).Start()
	default:
		sysbin.Hide(exec.Command("xdg-open", target)).Start()
	}
}

func pubKey() ed25519.PublicKey {
	pk, err := bundle.ParsePublicKey(embeddedPub)
	if err != nil {
		panic(err) // built in: cannot happen
	}
	return pk
}

// start runs the controller with the kept (or shipped) profile and the saved choices.
func start() {
	starting.Store(true)
	defer starting.Store(false)
	p := loadPrefs()
	x, err := app.New(app.Config{Bundle: bundleBeside(), PubKey: pubKey(), Listen: "127.0.0.1:1080",
		Status: "127.0.0.1:9091", StateDir: dir, BasePort: 42000, AllowDirect: p.Direct != "off",
		SingBox: cores["sing-box"], Xray: cores["xray"]})
	if err == nil {
		setHelper(x)
		x.SetLang(i18n.Lang())
		if err = x.Start(); err != nil {
			x.Stop()
			x = nil
		}
	}
	if err == nil && p.Mode != app.ModeOff {
		if e := x.SetMode(p.Mode); e != nil {
			log.Printf("mode %s: %v", p.Mode, e)
			if p.Mode == app.ModeTUN { // e.g. the Mac helper needs renewing: stay connected through the proxy
				x.SetMode(app.ModeProxy)
			}
		}
	}
	if err != nil {
		log.Printf("start: %v", err)
	}
	amu.Lock()
	a, startErr = x, err
	amu.Unlock()
}

func stop() {
	amu.Lock()
	x := a
	a = nil
	amu.Unlock()
	if x != nil {
		x.Stop()
	}
}

// importLink adds the profile behind a link (pasted in the window, or a vdtun:// link opened on Windows) and
// restarts with it.
func importLink(text string) (string, error) {
	text = strings.TrimSpace(text)
	if _, err := profile.Parse(text); err != nil {
		return "", errors.New(i18n.T("bad_link"))
	}
	var via *url.URL
	if x, _ := cur(); x != nil {
		via, _ = url.Parse("socks5h://127.0.0.1:1080") // the running tunnel first: the server may be blocked
	}
	pl, err := app.Import(dir, pubKey(), text, via)
	if err != nil {
		log.Printf("import: %v", err)
		return "", err
	}
	opMu.Lock()
	stop()
	start()
	opMu.Unlock()
	setMsg("")
	setInfo(i18n.T("profile_added", pl.User))
	log.Printf("now running profile %s", pl.User)
	return pl.User, nil
}

func restart() {
	opMu.Lock()
	defer opMu.Unlock()
	setMsg("")
	stop()
	start()
}

// connect: Connect turns on the chosen mode (system proxy unless TUN was chosen); Disconnect leaves only the
// local proxy port for programs set up by hand.
func connect(on bool) {
	x, _ := cur()
	if x == nil {
		return
	}
	m := app.ModeOff
	if on {
		m = onMode(loadPrefs())
		if ok, _ := x.CanTUN(); m == app.ModeTUN && !ok {
			m = app.ModeProxy
		}
	}
	setMsg("")
	if err := x.SetMode(m); err != nil {
		log.Printf("mode %s: %v", m, err)
		setMsg(err.Error())
	}
	savePrefs()
}

// chooseMode: proxy or tun; applied at once when connected, else remembered for Connect.
func chooseMode(m string) {
	if m != app.ModeProxy && m != app.ModeTUN {
		return
	}
	p := loadPrefs()
	p.OnMode = m
	writePrefs(p)
	if x, _ := cur(); x != nil && x.Mode() != app.ModeOff {
		connect(true)
	}
}

func language(l string) {
	if l != i18n.EN && l != i18n.RU {
		l = i18n.Auto
	}
	langPref = l
	i18n.Set(l)
	if x, _ := cur(); x != nil {
		x.SetLang(i18n.Lang())
	}
	savePrefs()
	if relabel != nil {
		relabel()
	}
}

var relabel func() // the tray menu texts, set in onReady

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--tun-helper" { // macOS: the root helper started by launchd
		runHelper(os.Args[2:])
		return
	}
	dir = stateDir()
	os.MkdirAll(dir, 0o700)
	langPref = loadPrefs().Lang
	i18n.Set(langPref)
	link, restarted, updated := "", false, false
	for _, arg := range os.Args[1:] {
		if strings.HasPrefix(strings.ToLower(arg), "vdtun:") {
			link = arg
		}
		restarted = restarted || arg == elevatedFlag || arg == updatedFlag
		updated = updated || arg == updatedFlag
	}
	ln, other := uiListen(link, restarted)
	if other {
		return // the running copy shows its window and adds the profile
	}
	if f, err := os.OpenFile(filepath.Join(dir, "vd-tun.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		log.SetOutput(io.MultiWriter(f, os.Stderr))
	}
	log.SetFlags(log.Ldate | log.Ltime)
	if haveEmbeddedCores {
		c, err := extractCores(embeddedCores, dir)
		if err != nil {
			log.Printf("cores: %v", err)
		}
		cores = c
	}
	registerLinks()
	if updated {
		log.Printf("updated to %s", version.Version)
		go cleanupUpdate()
	}
	go updateLoop()
	if ln != nil {
		go http.Serve(ln, uiHandler())
	}
	starting.Store(true)
	go func() {
		opMu.Lock()
		start()
		opMu.Unlock()
		if link != "" {
			if _, err := importLink(link); err != nil {
				setMsg(err.Error())
			}
		}
	}()
	showWindow()
	go watchMinimize()
	// Ctrl-C, logout, kill: leave through onExit so the system proxy is put back and the cores stop
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; shutdown() }()
	systray.Run(onReady, onExit)
}

var stopOnce sync.Once

// shutdown cleans up first (system proxy back, cores stopped) and only then ends the tray loop:
// on macOS systray.Quit terminates the process without waiting for onExit to finish.
func shutdown() {
	closeAppWindow() // a window hidden in the tray would otherwise stay behind
	stopOnce.Do(stop)
	systray.Quit()
}

func onExit() { stopOnce.Do(stop) }

func onReady() {
	setIcon(stateOff)
	systray.SetTitle("")
	mOpen := systray.AddMenuItem("", "")
	head := systray.AddMenuItem("", "")
	head.Disable()
	systray.AddSeparator()
	mConn := systray.AddMenuItem("", "")
	systray.AddSeparator()
	mQuit := systray.AddMenuItem("", "")
	if runtime.GOOS == "windows" {
		systray.SetOnTapped(showWindow) // left click opens the window, right click the menu
	}
	var rmu sync.Mutex
	refresh := func() {
		rmu.Lock()
		defer rmu.Unlock()
		s := uiStatus()
		mOpen.SetTitle(i18n.T("open_window"))
		mQuit.SetTitle(i18n.T("quit"))
		title, _ := s["title"].(string)
		if b, _ := s["boost"].(bool); b {
			title += " · " + i18n.T("boost_on")
		}
		head.SetTitle(short(title, 60))
		systray.SetTooltip(i18n.T("app") + ": " + title)
		if on, _ := s["connected"].(bool); on {
			mConn.SetTitle(i18n.T("disconnect"))
		} else {
			mConn.SetTitle(i18n.T("connect"))
		}
		if run, _ := s["running"].(bool); run {
			mConn.Enable()
		} else {
			mConn.Disable()
		}
		switch s["state"] {
		case "on":
			setIcon(stateOn)
		case "off", "starting":
			setIcon(stateOff)
		default:
			setIcon(stateBad)
		}
	}
	relabel = refresh
	refresh()
	go func() {
		for range time.Tick(2 * time.Second) {
			refresh()
		}
	}()
	go func() {
		for {
			select {
			case <-mOpen.ClickedCh:
				showWindow()
			case <-mConn.ClickedCh:
				if x, _ := cur(); x != nil {
					connect(x.Mode() == app.ModeOff)
				}
				refresh()
			case <-mQuit.ClickedCh:
				shutdown()
				return
			}
		}
	}()
}

func short(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
