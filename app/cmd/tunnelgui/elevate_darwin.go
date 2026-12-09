package main

// macOS whole-computer mode: a root helper (this binary with --tun-helper, see internal/tunhelper) is installed
// once as a LaunchDaemon after the administrator password, and runs sing-box in TUN mode for this user only.
// The app itself never runs as root. A new build of the app installs its own helper again (one more prompt).

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"tunnelapp/internal/app"
	"tunnelapp/internal/i18n"
	"tunnelapp/internal/sysbin"
	"tunnelapp/internal/tunhelper"
)

const canElevate = true

const elevatedFlag = "--restarted-as-admin" // not used on macOS

// helperProto: what the app and the helper say to each other; bump it when that changes.
const helperProto = "2:" // 2: start carries the VPN domain list

const (
	helperLabel = "app.vdtun.helper"
	helperBin   = "/Library/PrivilegedHelperTools/app.vdtun.helper"
	helperPlist = "/Library/LaunchDaemons/app.vdtun.helper.plist"
	helperDir   = "/Library/Application Support/VD-TUN helper"
	helperLog   = "/Library/Logs/VD-TUN-helper.log"
)

func fileHash(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil))
}

var selfHash = sync.OnceValue(func() string {
	exe, _ := os.Executable()
	return fileHash(exe)
})

// runHelper: the root service (started by launchd).
func runHelper(args []string) {
	uid := -1
	for i, a := range args {
		if a == "--uid" && i+1 < len(args) {
			uid, _ = strconv.Atoi(args[i+1])
		}
	}
	log.SetFlags(log.Ldate | log.Ltime)
	if os.Geteuid() != 0 || uid <= 0 {
		log.Fatalf("helper: must run as root with --uid (euid %d, uid %d)", os.Geteuid(), uid)
	}
	if !haveEmbeddedCores {
		log.Fatal("helper: this build has no built-in cores")
	}
	os.MkdirAll(helperDir, 0o700)
	os.Chmod(helperDir, 0o700)
	c, err := extractCores(embeddedCores, helperDir)
	if err != nil || c["sing-box"] == "" {
		log.Fatalf("helper: cores: %v", err)
	}
	s := &tunhelper.Server{UID: uid, SingBox: c["sing-box"], Dir: helperDir, Version: helperProto + selfHash(),
		Log: func(m string) { log.Print(m) }}
	ln, err := s.Listen(tunhelper.Socket)
	if err != nil {
		log.Fatalf("helper: %v", err)
	}
	log.Printf("helper: serving user %d", uid)
	log.Fatal(s.Serve(ln))
}

// macHelper: the app's view of the helper.
type macHelper struct {
	cl *tunhelper.Client
	mu sync.Mutex
	at time.Time
	ok bool
	wy string
}

// Ready asks the helper for its version (at most every 3 s: the window polls every 2).
func (h *macHelper) Ready() (bool, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if time.Since(h.at) < 3*time.Second {
		return h.ok, h.wy
	}
	h.at = time.Now()
	v, err := h.cl.Version()
	switch {
	case err != nil:
		h.ok, h.wy = false, "need_helper"
	case !strings.HasPrefix(v, helperProto): // an app update alone does not need a new helper; a new protocol does
		h.ok, h.wy = false, "update_helper"
	default:
		h.ok, h.wy = true, ""
	}
	return h.ok, h.wy
}

func (h *macHelper) Start(port int, ips []string) error { return h.cl.Start(port, ips) }
func (h *macHelper) Stop()                              { h.cl.Stop() }

func (h *macHelper) forget() {
	h.mu.Lock()
	h.at = time.Time{}
	h.mu.Unlock()
}

var helper = &macHelper{cl: tunhelper.NewClient(tunhelper.Socket)}

func setHelper(x interface{}) {
	if a, ok := x.(*app.App); ok {
		a.Helper = helper
	}
}

// sq quotes for /bin/sh.
func sq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// elevate installs (or updates) the helper; macOS asks for the administrator password. No restart.
func elevate() (restart bool, err error) {
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return false, err
	}
	script := helperScript(exe, selfHash(), os.Getuid())
	prompt := i18n.T("helper_prompt")
	cmd := sysbin.Command("osascript", "-e", "on run argv",
		"-e", "do shell script (item 1 of argv) with prompt (item 2 of argv) with administrator privileges",
		"-e", "end run", script, prompt)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "-128") { // the user cancelled
			return false, errors.New(i18n.T("helper_cancelled"))
		}
		return false, fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	helper.forget()
	for i := 0; i < 30; i++ { // launchd starts it at once; wait for its socket
		if ok, _ := helper.Ready(); ok {
			return false, nil
		}
		time.Sleep(200 * time.Millisecond)
		helper.forget()
	}
	return false, errors.New(i18n.T("helper_noanswer"))
}

// helperScript: what runs as root after the password: copy this build (checked against hash), the launchd job, start.
func helperScript(exe, hash string, uid int) string {
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>ProgramArguments</key><array><string>%s</string><string>--tun-helper</string><string>--uid</string><string>%d</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>StandardErrorPath</key><string>%s</string>
</dict></plist>
`, helperLabel, helperBin, uid, helperLog)
	// the copy is checked against the hash taken before the prompt: what runs as root is this very build
	return strings.Join([]string{
		"set -e",
		"mkdir -p /Library/PrivilegedHelperTools",
		"cp " + sq(exe) + " " + sq(helperBin+".new"),
		"chown root:wheel " + sq(helperBin+".new"),
		"chmod 755 " + sq(helperBin+".new"),
		"[ \"$(shasum -a 256 " + sq(helperBin+".new") + " | cut -d' ' -f1)\" = " + sq(hash) + " ] || { rm -f " + sq(helperBin+".new") + "; exit 3; }",
		"launchctl bootout system/" + helperLabel + " 2>/dev/null || true",
		"mv -f " + sq(helperBin+".new") + " " + sq(helperBin),
		"printf '%s' " + sq(plist) + " > " + sq(helperPlist),
		"chown root:wheel " + sq(helperPlist),
		"chmod 644 " + sq(helperPlist),
		"launchctl bootstrap system " + sq(helperPlist),
	}, "\n")
}
