// vdtun - VD-TUN console client: adaptive path controller over sing-box / Xray.
//
//	vdtun -bundle bundle.json [-listen 127.0.0.1:1080] [-status 127.0.0.1:9091] [-allow-direct]
//
// Apps use it as a SOCKS5 or HTTP proxy. Status page: http://127.0.0.1:9091/
package main

import (
	_ "embed"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"tunnelapp/internal/app"
	"tunnelapp/internal/bundle"
)

//go:embed tactics.pub
var embeddedPub []byte

func defaultStateDir() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "VD-TUN")
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".vd-tun")
}

func main() {
	var c app.Config
	var pub string
	flag.StringVar(&c.Bundle, "bundle", "", "signed tactics bundle (optional once one is stored)")
	flag.StringVar(&pub, "pubkey", "", "tactics public key (default: built in)")
	flag.StringVar(&c.Listen, "listen", "127.0.0.1:1080", "local proxy (SOCKS5 and HTTP)")
	flag.StringVar(&c.Status, "status", "127.0.0.1:9091", "status page (empty to disable)")
	flag.StringVar(&c.StateDir, "state-dir", defaultStateDir(), "where bundle, learning and telemetry are kept")
	flag.StringVar(&c.SingBox, "singbox", "", "sing-box binary (default: bundled or PATH)")
	flag.StringVar(&c.Xray, "xray", "", "xray binary (default: bundled or PATH)")
	flag.IntVar(&c.BasePort, "base-port", 42000, "first local port for per-path core inbounds")
	flag.BoolVar(&c.AllowDirect, "allow-direct", false,
		"also use direct paths to the foreign exit (default: everything via the RU entry)")
	importLink := flag.String("import", "", "add the profile behind this link (vdtun://add?u=... or https URL), then run")
	flag.StringVar(&c.Mode, "mode", "off", "off (apps use the port), proxy (system proxy), tun (whole computer, admin)")
	flag.Parse()
	c.External = c.Mode == "off" // the apps use the port themselves
	log.SetFlags(log.Ltime)

	var err error
	if pub != "" {
		c.PubKey, err = bundle.LoadPublicKey(pub)
	} else {
		c.PubKey, err = bundle.ParsePublicKey(embeddedPub)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "public key:", err)
		os.Exit(2)
	}
	if *importLink != "" {
		pl, err := app.Import(c.StateDir, c.PubKey, *importLink, nil)
		if err != nil {
			log.Fatalf("import: %v", err)
		}
		log.Printf("profile %s v%d added", pl.User, pl.Version)
	}
	a, err := app.New(c)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := a.Start(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	a.Stop()
}
