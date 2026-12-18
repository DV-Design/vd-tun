// Package bundle verifies signed tactics bundles (list of path variants + policy).
//
// File: {"format":"tunnelctl/2","payload":"<base64 JSON bytes>","sig":"<base64 Ed25519 over those bytes>"}.
// The version only grows: a client never goes back to an older bundle (anti-rollback).
package bundle

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"
)

const (
	Format        = "tunnelctl/2"
	PayloadFormat = "tunnelctl/1"
)

type Variant struct {
	ID      string          `json:"id"`
	Tags    []string        `json:"tags"`
	Prior   []float64       `json:"prior"`
	SingBox json.RawMessage `json:"singbox"`
	Xray    json.RawMessage `json:"xray"`
	Via     *Via            `json:"via,omitempty"` // 0.4.0: the way to the server is our own carrier; older apps see no core and skip it
}

// Via: an outbound whose connection goes through a carrier of the app instead of straight to its server.
type Via struct {
	Kind    string          `json:"kind"`          // "call": looks like a video call; "back": the server connects to us; "sklad": a cloud storage
	Addr    string          `json:"addr"`          // call: "ip:port"; back: the signalling service, asked through the VPN
	SNI     string          `json:"sni,omitempty"` // call, sklad
	Key     string          `json:"key"`           // base64
	SingBox json.RawMessage `json:"singbox"`       // the outbound; the app fills in server and port
}

func (v *Variant) Has(tag string) bool {
	for _, t := range v.Tags {
		if t == tag {
			return true
		}
	}
	return false
}

func (v *Variant) HasCore(core string) bool {
	var raw json.RawMessage
	if v.Via != nil {
		return core == "singbox" && len(v.Via.SingBox) > 0
	}
	if core == "singbox" {
		raw = v.SingBox
	} else {
		raw = v.Xray
	}
	return len(raw) > 0 && string(raw) != "null"
}

type Payload struct {
	Format   string                 `json:"format"`
	Version  int64                  `json:"version"`
	Issued   int64                  `json:"issued"`
	Expires  int64                  `json:"expires"`
	User     string                 `json:"user"`
	Policy   map[string]interface{} `json:"policy"`
	Sources  []string               `json:"sources"`
	Variants []Variant              `json:"variants"`
	// Sites that go through the tunnel although Russian; absent = the app's built-in list.
	VPNDomains []string `json:"vpn_domains,omitempty"`
	// Our resolver, asked through the tunnel over TCP, "ip:port"; absent = DoH 1.1.1.1 through the tunnel.
	DNS string `json:"dns,omitempty"`
	// More settings that used to be built in (0.3.9); absent = the app's default (sysproxy.Default*).
	RUDomains []string `json:"ru_domains,omitempty"` // suffixes that go direct
	DirectDNS string   `json:"direct_dns,omitempty"` // "ip:port" asked directly for Russian names (Android)
	GeoIPURL  string   `json:"geoip_url,omitempty"`  // GeoIP-RU rule set for whole-computer mode (https)
	CheckURL  string   `json:"check_url,omitempty"`  // path check, must answer 204 (https)
	SpeedURL  string   `json:"speed_url,omitempty"`  // direct-path speed check, "{bytes}" = size (https)
	// Remote management (all inside the signature): "" / "active", "suspended" (no paths, show the notice,
	// keep asking for a new profile) or "revoked" (forget the profile). Notice: message per language.
	Status string            `json:"status,omitempty"`
	Notice map[string]string `json:"notice,omitempty"`
}

const (
	StatusActive    = "active"
	StatusSuspended = "suspended"
	StatusRevoked   = "revoked"
)

// Active: the profile carries paths to use.
func (p *Payload) Active() bool { return p.Status == "" || p.Status == StatusActive }

type doc struct {
	Format  string `json:"format"`
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

// LoadPublicKey reads an Ed25519 public key in PEM (openssl pkey -pubout) form.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePublicKey(b)
}

func ParsePublicKey(pemBytes []byte) (ed25519.PublicKey, error) {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return nil, errors.New("no PEM block")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	pk, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("not an Ed25519 key")
	}
	return pk, nil
}

var ErrExpired = errors.New("bundle: expired")

// Verify checks signature, format and expiry and returns the payload.
func Verify(raw []byte, pk ed25519.PublicKey) (*Payload, error) {
	p, err := VerifyAllowExpired(raw, pk)
	if err != nil {
		return nil, err
	}
	if p.Expired() {
		return nil, ErrExpired
	}
	return p, nil
}

func (p *Payload) Expired() bool { return p.Expires < time.Now().Unix() }

// VerifyAllowExpired checks signature and format only. For the bundle we already run with: an expired one still
// beats no connection at all while a fresh one cannot be fetched (anti-rollback still applies).
func VerifyAllowExpired(raw []byte, pk ed25519.PublicKey) (*Payload, error) {
	var d doc
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	if d.Format != Format {
		return nil, errors.New("bundle: unknown format")
	}
	data, err := base64.StdEncoding.DecodeString(d.Payload)
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(d.Sig)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pk, data, sig) {
		return nil, errors.New("bundle: bad signature")
	}
	var p Payload
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	if p.Format != PayloadFormat {
		return nil, errors.New("bundle: unknown payload format")
	}
	switch p.Status {
	case "", StatusActive:
		if len(p.Variants) == 0 {
			return nil, errors.New("bundle: bad variant count")
		}
	case StatusSuspended, StatusRevoked:
		p.Variants = nil // a switched-off profile carries no paths, whatever it says
	default:
		return nil, errors.New("bundle: unknown status")
	}
	if len(p.Variants) > 1000 {
		return nil, errors.New("bundle: bad variant count")
	}
	return &p, nil
}

func LoadFile(path string, pk ed25519.PublicKey) (*Payload, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Verify(b, pk)
}
