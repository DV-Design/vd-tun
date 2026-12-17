package main

// The app window: a small page served by the app on 127.0.0.1 and shown in an app window (Edge on Windows,
// Chrome/Edge or the default browser on macOS). It is the main way to use VD-TUN; the tray keeps it running.
//
// Only this user's own programs can reach it, and only with the key: the window gets it once in the URL and keeps
// it in an HttpOnly SameSite=Strict cookie; a second copy of the app reads it from <state>/ui-key. Every change is a
// POST with a JSON body and an X-VDTUN header (web pages cannot send that to us without a CORS preflight, which we
// never allow), and the Host header must be our own address (no DNS rebinding).

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tunnelapp/internal/app"
	"tunnelapp/internal/bundle"
	"tunnelapp/internal/i18n"
	"tunnelapp/internal/version"
)

//go:embed ui.html
var uiHTML []byte

const uiPort = 19190

var (
	uiKey   string
	uiAddr  string // 127.0.0.1:port
	winGen  atomic.Int64
	infoMu  sync.Mutex
	info    string
	infoTil time.Time
)

func setInfo(s string) {
	infoMu.Lock()
	info, infoTil = s, time.Now().Add(15*time.Second)
	infoMu.Unlock()
}

func curInfo() string {
	infoMu.Lock()
	defer infoMu.Unlock()
	if time.Now().After(infoTil) {
		return ""
	}
	return info
}

func newKey() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// uiListen takes the fixed port; if another copy of VD-TUN has it, hands it the link (if any), asks it to show its
// window and reports true: this copy should exit.
func uiListen(link string, wait bool) (net.Listener, bool) {
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(uiPort))
	for i := 0; err != nil && wait && i < 40; i++ { // restarted as administrator: the old copy is quitting
		time.Sleep(250 * time.Millisecond)
		ln, err = net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(uiPort))
	}
	if err != nil {
		if forward(link) {
			return nil, true
		}
		if ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			log.Printf("window: %v", err)
			return nil, false
		}
	}
	uiAddr = ln.Addr().String()
	uiKey = newKey()
	os.WriteFile(filepath.Join(dir, "ui-key"), []byte(uiKey), 0o600)
	return ln, false
}

func forward(link string) bool {
	k, err := os.ReadFile(filepath.Join(dir, "ui-key"))
	if err != nil {
		return false
	}
	body, _ := json.Marshal(map[string]string{"link": link})
	req, _ := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d/api/open", uiPort), bytes.NewReader(body))
	req.Header.Set("X-VDTUN-Key", strings.TrimSpace(string(k)))
	req.Header.Set("Content-Type", "application/json")
	c := &http.Client{Timeout: 5 * time.Second}
	r, err := c.Do(req)
	if err != nil {
		return false
	}
	r.Body.Close()
	return r.StatusCode == 200
}

func uiURL() string { return "http://" + uiAddr + "/?k=" + uiKey }

// showWindow opens a new app window; an older one sees the newer generation number and closes itself.
func showWindow() {
	if uiAddr == "" {
		return
	}
	if raiseWindow() { // Windows: the window is there (maybe hidden in the tray): bring it back
		return
	}
	winGen.Add(1)
	if os.Getenv("VDTUN_NO_WINDOW") != "" { // tests: the page is opened by hand
		return
	}
	openWindow(uiURL())
}

func eq(a, b string) bool { return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func uiHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if k := r.URL.Query().Get("k"); k != "" {
			if !eq(k, uiKey) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "vdtun", Value: uiKey, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		if !authed(r) {
			http.Error(w, "Open VD-TUN from its icon / Откройте VD-TUN через значок", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(uiHTML)
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		writeJSON(w, uiStatus())
	})
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || !postOK(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var in struct {
			On   bool   `json:"on"`
			Mode string `json:"mode"`
			Lang string `json:"lang"`
			Link string `json:"link"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&in)
		out := map[string]interface{}{"ok": true}
		switch strings.TrimPrefix(r.URL.Path, "/api/") {
		case "connect":
			connect(in.On)
		case "mode":
			chooseMode(in.Mode)
		case "direct":
			if x, _ := cur(); x != nil {
				x.SetAllowDirect(in.On)
				savePrefs()
			}
		case "stats":
			if x, _ := cur(); x != nil {
				x.SetShareStats(in.On)
			} else {
				app.SetShareStatsIn(dir, in.On)
			}
		case "lang":
			language(in.Lang)
		case "import":
			if user, err := importLink(in.Link); err != nil {
				out = map[string]interface{}{"error": err.Error()}
			} else {
				out["user"] = user
			}
		case "directtest":
			if x, _ := cur(); x != nil {
				x.StartDirectTest()
			}
		case "update":
			if x, _ := cur(); x != nil {
				go x.RefreshNow()
			}
			go checkUpdate()
		case "appupdate":
			go runUpdate()
		case "restart":
			go restart()
		case "elevate": // for whole-computer mode: the new copy starts in it (connected) or with it chosen
			before := loadPrefs()
			p := before
			p.OnMode = app.ModeTUN
			if x, _ := cur(); x != nil && x.Mode() != app.ModeOff {
				p.Mode = app.ModeTUN
			}
			writePrefs(p)
			restart, err := elevate()
			switch {
			case err != nil: // the user said no to the prompt
				writePrefs(before)
				out = map[string]interface{}{"error": err.Error()}
				setMsg(err.Error())
			case restart: // Windows: the new copy takes over
				go func() { time.Sleep(200 * time.Millisecond); shutdown() }() // quitting does not touch prefs.json
			default: // macOS: the helper is there now; switch at once if connected
				setMsg("")
				if x, _ := cur(); x != nil && x.Mode() != app.ModeOff {
					connect(true)
				}
			}
		case "folder":
			openThing(dir)
		case "open": // from a second copy of the app (a vdtun:// link was opened, or it was started again)
			if in.Link != "" {
				go func() {
					if user, err := importLink(in.Link); err != nil {
						setMsg(err.Error())
					} else {
						log.Printf("profile added from a link: %s", user)
					}
				}()
			}
			showWindow()
		case "quit":
			go func() { time.Sleep(300 * time.Millisecond); shutdown() }()
		default:
			http.NotFound(w, r)
			return
		}
		writeJSON(w, out)
	})
	return hostOnly(mux)
}

func hostOnly(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, _ := net.SplitHostPort(uiAddr)
		if r.Host != "127.0.0.1:"+port && r.Host != "localhost:"+port {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; "+
			"style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
		h.ServeHTTP(w, r)
	})
}

func authed(r *http.Request) bool {
	c, err := r.Cookie("vdtun")
	return err == nil && eq(c.Value, uiKey)
}

// postOK: the window (cookie + X-VDTUN header + JSON) or a second copy of the app (key header).
func postOK(r *http.Request) bool {
	if eq(r.Header.Get("X-VDTUN-Key"), uiKey) {
		return true
	}
	return authed(r) && r.Header.Get("X-VDTUN") == "1" &&
		strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

var uiKeys = []string{"connected", "disconnected", "connect", "disconnect", "add_title", "add_hint", "link_ph", "paste",
	"add", "adding", "settings", "mode", "mode_proxy", "mode_proxy_tip", "mode_tun", "mode_tun_tip", "direct",
	"direct_tip", "advanced", "stats", "stats_tip", "language", "lang_auto", "update_profile", "change_profile", "open_folder", "retry", "quit",
	"close_hint", "close_hint_mac", "quit_confirm", "profile", "run_admin", "tun_short", "dt_title", "dt_about", "dt_button",
	"dt_again", "boost_on", "boost_tip", "download", "upload", "total", "session"}

var connAt atomic.Int64 // when the current session started (unix seconds), 0: not connected

func uiStatus() map[string]interface{} {
	t := map[string]string{}
	for _, k := range uiKeys {
		t[k] = i18n.T(k)
	}
	p := loadPrefs()
	s := map[string]interface{}{"t": t, "gen": winGen.Load(), "os": runtime.GOOS, "version": i18n.T("version", version.Version), "lang": langPref, "lang_ui": i18n.Lang(),
		"on_mode": onMode(p), "info": curInfo(), "msg": msg(), "stats": app.ShareStatsIn(dir)}
	x, err := cur()
	if x == nil {
		s["running"] = false
		s["connected"] = false
		switch {
		case starting.Load():
			s["state"], s["title"] = "starting", i18n.T("starting")
		case errors.Is(err, app.ErrNoProfile):
			s["state"], s["title"] = "noprofile", i18n.T("no_profile")
		default:
			s["state"], s["title"] = "error", i18n.T("not_started")
			if err != nil && msg() == "" {
				s["msg"] = err.Error()
			}
		}
		return s
	}
	mode := x.Mode()
	canTUN, why := x.CanTUN()
	pst, user, notice := x.Profile()
	healthy := x.HealthyPaths()
	connected := mode != app.ModeOff
	state, title := "off", i18n.T("disconnected")
	switch {
	case pst != bundle.StatusActive:
		state, title = "bad", i18n.T(pst)
	case !connected:
	case healthy == 0:
		state, title = "bad", i18n.T("no_paths")
	default:
		state, title = "on", i18n.T("connected")
	}
	sub := i18n.T("network", x.NetLabel())
	if connected && healthy > 0 {
		sub = i18n.T("working", healthy) + " · " + x.NetLabel()
	}
	s["running"] = true
	s["connected"] = connected
	// traffic through the tunnel, as on Android: totals here, speeds from the change between two polls
	s["down"], s["up"] = x.Front.Down.Load(), x.Front.Up.Load()
	if connected {
		connAt.CompareAndSwap(0, time.Now().Unix())
		s["session_s"] = time.Now().Unix() - connAt.Load()
	} else {
		connAt.Store(0)
	}
	s["state"], s["title"], s["sub"] = state, title, sub
	s["user"], s["notice"] = user, notice
	s["can_tun"] = canTUN
	if !canTUN {
		s["tun_why"] = i18n.T(why)
		s["upd"] = updStatus()
		s["can_elevate"] = canElevate && (why == "need_admin" || why == "need_helper" || why == "update_helper")
		if why == "need_helper" || why == "update_helper" {
			s["elevate_text"] = i18n.T("helper_button")
		}
	}
	s["direct"] = x.AllowDirect()
	s["boost"] = state == "on" && x.Boost() == "on"
	s["dt"] = directTestStatus(x)
	return s
}

// directTestStatus: the state of the direct path in this network (auto mode), and the speed test's progress or its
// last result here, as text for the window.
func directTestStatus(x *app.App) map[string]interface{} {
	running, done, total, r := x.DirectTestState()
	out := map[string]interface{}{"running": running, "tested": r != nil}
	st := x.DirectState()
	out["state"] = st
	switch st {
	case "ok":
		out["state_text"] = i18n.T("ds_ok")
	case "down":
		_, since, recheck, _ := x.Sel.DirectDown(x.NetID())
		out["state_text"] = i18n.T("ds_down", since.Format("15:04"), recheck.Format("15:04"))
	default:
		out["state_text"] = i18n.T("ds_" + st)
	}
	if running {
		out["text"] = i18n.T("dt_running", done, total)
		return out
	}
	if r == nil {
		out["text"] = i18n.T("dt_never")
		return out
	}
	ru := i18n.T("dt_ru_fail")
	if r.RU != nil && r.RU.OK {
		ru = i18n.T("dt_ru_mbps", fmtMbps(r.RU.Mbps))
	}
	good := false
	switch r.Verdict {
	case app.DirectWorks:
		out["text"], good = i18n.T("dt_works", r.OKCount, len(r.Direct), fmtMbps(r.Best.Mbps), ru), true
	case app.DirectSlower:
		ruMbps := "—"
		if r.RU != nil {
			ruMbps = fmtMbps(r.RU.Mbps)
		}
		out["text"] = i18n.T("dt_slower", fmtMbps(r.Best.Mbps), ruMbps)
	case app.DirectBlocked:
		out["text"] = i18n.T("dt_blocked", r.MaxKB)
	case app.DirectUnreachable:
		out["text"] = i18n.T("dt_unreachable")
	default:
		out["text"] = i18n.T("dt_none")
	}
	out["verdict"] = r.Verdict
	out["good"] = good
	t := time.Unix(r.At, 0)
	when := t.Format("02.01 15:04")
	if y, m, d := time.Now().Date(); t.Year() == y && t.Month() == m && t.Day() == d {
		when = t.Format("15:04")
	}
	out["when"] = i18n.T("dt_when", when, r.Label)
	return out
}

func fmtMbps(v float64) string {
	if v >= 10 {
		return strconv.FormatFloat(v, 'f', 0, 64)
	}
	return strconv.FormatFloat(v, 'f', 1, 64)
}
