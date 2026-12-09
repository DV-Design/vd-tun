// tunconf prints the TUN-mode sing-box config for a bundle (for checking with "sing-box check").
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"tunnelapp/internal/bundle"
	"tunnelapp/internal/sysproxy"
	"tunnelapp/internal/tun"
)

func main() {
	b := flag.String("bundle", "", "bundle")
	pub := flag.String("pubkey", "", "public key")
	flag.Parse()
	pk, err := bundle.LoadPublicKey(*pub)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	p, err := bundle.LoadFile(*b, pk)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	sysproxy.SetVPNDomains(p.VPNDomains)
	sysproxy.SetDNS(p.DNS)
	sysproxy.SetRUDomains(p.RUDomains)
	sysproxy.SetGeoIPURL(p.GeoIPURL)
	ips := tun.ServerIPs(p.Variants)
	fmt.Fprintln(os.Stderr, "excluded server IPs:", len(ips))
	c, err := tun.Config(tun.Options{Mixed: "127.0.0.1:1080", ServerIPs: ips, RUDomains: sysproxy.RUDomains(), VPNDomains: sysproxy.VPNDomains(), DNS: sysproxy.DNS(), GeoIPURL: sysproxy.GeoIPURL(), RuleSetDir: "/tmp"})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", " ")
	e.Encode(c)
}
