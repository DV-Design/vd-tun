package main

// App updates: checked on the profile's server (internal/update) a minute after start and every 6 hours; the
// "Update" button downloads the package (signed manifest, size and hash checked), puts it in place of this copy
// (installUpdate, per platform) and starts it; the new copy takes over the window port and reconnects as before.

import (
	"context"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"tunnelapp/internal/i18n"
	"tunnelapp/internal/update"
	"tunnelapp/internal/version"
)

const updatedFlag = "--updated"

type updState struct {
	mu          sync.Mutex
	latest      *update.Info
	busy        bool
	done, total int64
	err         string
	checking    bool
}

var upd updState

func updSources() []update.Source {
	x, _ := cur()
	if x == nil {
		return nil
	}
	self, _ := url.Parse("socks5h://127.0.0.1:1080")
	var out []update.Source
	for _, l := range x.UpdateLinks() {
		out = append(out, update.Source{Link: l, PubKey: pubKey(), Proxies: []*url.URL{self, nil}})
	}
	return out
}

// checkUpdate asks the server for the newest version; quiet on failure (no network, old server).
func checkUpdate() {
	if updatePackage == "" {
		return
	}
	upd.mu.Lock()
	if upd.checking || upd.busy {
		upd.mu.Unlock()
		return
	}
	upd.checking = true
	upd.mu.Unlock()
	defer func() { upd.mu.Lock(); upd.checking = false; upd.mu.Unlock() }()
	for _, s := range updSources() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		in, err := s.Check(ctx)
		cancel()
		if err != nil {
			log.Printf("update check: %v", err)
			continue
		}
		upd.mu.Lock()
		_, mine := in.Files[updatePackage] // a version may be for other systems only
		if mine && update.Newer(in.Version, version.Version) {
			if upd.latest == nil || upd.latest.Version != in.Version {
				log.Printf("update: %s available (this is %s)", in.Version, version.Version)
			}
			upd.latest = in
		} else {
			upd.latest = nil
		}
		upd.mu.Unlock()
		return
	}
}

func updateLoop() {
	time.Sleep(time.Minute)
	for {
		checkUpdate()
		time.Sleep(6 * time.Hour)
	}
}

// runUpdate: the button. Downloads, installs, starts the new copy and quits this one.
func runUpdate() {
	upd.mu.Lock()
	in := upd.latest
	if in == nil || upd.busy || updatePackage == "" {
		upd.mu.Unlock()
		return
	}
	upd.busy, upd.err, upd.done, upd.total = true, "", 0, in.Files[updatePackage].Size
	upd.mu.Unlock()
	fail := func(err error) {
		log.Printf("update: %v", err)
		upd.mu.Lock()
		upd.busy, upd.err = false, i18n.T("upd_failed", err.Error())
		upd.mu.Unlock()
	}
	d := filepath.Join(dir, "update")
	os.RemoveAll(d)
	if err := os.MkdirAll(d, 0o700); err != nil {
		fail(err)
		return
	}
	dst := filepath.Join(d, updatePackage)
	var err error
	for _, s := range updSources() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		err = s.Download(ctx, in, updatePackage, dst, func(done, total int64) {
			upd.mu.Lock()
			upd.done, upd.total = done, total
			upd.mu.Unlock()
		})
		cancel()
		if err == nil {
			break
		}
	}
	if err != nil {
		fail(err)
		return
	}
	log.Printf("update: %s downloaded and verified, installing", in.Version)
	if err := installUpdate(dst); err != nil { // puts the new copy in place and starts it
		fail(err)
		return
	}
	log.Printf("update: %s started, quitting", in.Version)
	time.Sleep(300 * time.Millisecond)
	shutdown()
}

// updStatus for the window: nil when there is nothing to show.
func updStatus() map[string]interface{} {
	upd.mu.Lock()
	defer upd.mu.Unlock()
	if upd.latest == nil {
		return nil
	}
	s := map[string]interface{}{"version": upd.latest.Version, "busy": upd.busy, "error": upd.err,
		"text": i18n.T("upd_available", upd.latest.Version), "button": i18n.T("upd_button")}
	if upd.busy {
		pct := 0
		if upd.total > 0 {
			pct = int(upd.done * 100 / upd.total)
		}
		s["text"] = i18n.T("upd_downloading", pct)
		if upd.total > 0 && upd.done >= upd.total {
			s["text"] = i18n.T("upd_installing")
		}
	}
	return s
}
