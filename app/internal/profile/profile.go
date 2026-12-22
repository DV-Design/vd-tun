// Package profile: where a user's signed bundle comes from and how it is fetched.
//
// A profile link is what the user pastes once (or what a subscription page offers):
//
//	vdtun://add?u=https://203.0.113.10:8443/<token>/vdtun.json[&pin=<base64 SHA-256 of the server key>]
//
// or just the https URL. Without a pin the server certificate is checked the usual way (system roots); with a
// pin only a certificate with that public key is accepted (for servers without a public certificate).
// The link is kept in source.json next to the bundle together with the ETag of the last answer, so periodic
// checks cost one request with an empty 304 reply when nothing changed. Authenticity never depends on TLS:
// the bundle itself is signed.
package profile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	Scheme  = "vdtun"
	MaxBody = 4 << 20
	file    = "source.json"
)

type Link struct {
	URL string `json:"url"`
	Pin string `json:"pin,omitempty"` // base64 SHA-256 of the certificate's SubjectPublicKeyInfo
}

// Source: the user's profile link and what we know about its last answer.
type Source struct {
	Link
	ETag string `json:"etag,omitempty"`
}

var ErrLink = errors.New("not a VD-TUN profile link")

// Parse accepts "vdtun://add?u=...&pin=..." or a plain https URL; surrounding spaces and quotes are ignored.
func Parse(s string) (Link, error) {
	s = strings.Trim(strings.TrimSpace(s), "\"'<>")
	if len(s) == 0 || len(s) > 2048 {
		return Link{}, ErrLink
	}
	l := Link{URL: s}
	if strings.HasPrefix(strings.ToLower(s), Scheme+":") {
		u, err := url.Parse(s)
		if err != nil || u.Host != "add" {
			return Link{}, ErrLink
		}
		q := u.Query()
		l = Link{URL: q.Get("u"), Pin: q.Get("pin")}
	}
	u, err := url.Parse(l.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return Link{}, ErrLink
	}
	if l.Pin != "" {
		// a "+" left unescaped in a hand-made link arrives as a space
		l.Pin = strings.ReplaceAll(strings.TrimPrefix(l.Pin, "sha256/"), " ", "+")
		if b, err := base64.StdEncoding.DecodeString(l.Pin); err != nil || len(b) != sha256.Size {
			if b, err = base64.RawURLEncoding.DecodeString(l.Pin); err != nil || len(b) != sha256.Size {
				return Link{}, fmt.Errorf("%w: bad pin", ErrLink)
			}
			l.Pin = base64.StdEncoding.EncodeToString(b)
		}
	}
	return l, nil
}

// String: the shareable vdtun:// form.
func (l Link) String() string {
	q := url.Values{"u": {l.URL}}
	if l.Pin != "" {
		q.Set("pin", l.Pin)
	}
	return Scheme + "://add?" + q.Encode()
}

// PinOf: the pin of a certificate (for building links).
func PinOf(c *x509.Certificate) string {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(h[:])
}

func (l Link) tlsConfig() *tls.Config {
	// Classic keys only: with the post-quantum one the first message takes two packets, and mobile operators in Russia
	// let only the first of them through (seen at the server on MTS and MegaFon).
	c := &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
	if l.Pin == "" {
		return c
	}
	// pinned: the chain is not checked against system roots, only the leaf key against the pin
	c.InsecureSkipVerify = true // #nosec G402 -- replaced by the pin check below
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 || PinOf(cs.PeerCertificates[0]) != l.Pin {
			return errors.New("profile server key does not match the pin")
		}
		return nil
	}
	return c
}

// HTTPClient talks to the profile server (its pin, if any), through proxy (socks5h://...) when given. No overall
// timeout: callers bound requests with a context (an app update is tens of megabytes).
func (l Link) HTTPClient(proxy *url.URL) *http.Client {
	tr := &http.Transport{TLSClientConfig: l.tlsConfig(), DisableKeepAlives: true,
		DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, TLSHandshakeTimeout: 10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second}
	if proxy != nil {
		tr.Proxy = http.ProxyURL(proxy)
	}
	return &http.Client{Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// ErrNotModified: the server says the profile has not changed since etag.
var ErrNotModified = errors.New("profile not modified")

// Fetch gets the profile body, through proxy (socks5h://...) when given, else directly.
// Returns the body and the new ETag, or ErrNotModified.
func Fetch(ctx context.Context, l Link, proxy *url.URL, etag string) ([]byte, string, error) {
	tr := &http.Transport{TLSClientConfig: l.tlsConfig(), DisableKeepAlives: true,
		DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, TLSHandshakeTimeout: 10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second}
	if proxy != nil {
		tr.Proxy = http.ProxyURL(proxy)
	}
	cl := &http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.URL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "VD-TUN")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		return nil, etag, ErrNotModified
	default:
		return nil, "", fmt.Errorf("profile server: %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return nil, "", err
	}
	if len(body) > MaxBody {
		return nil, "", errors.New("profile too large")
	}
	return bytes.TrimSpace(body), resp.Header.Get("ETag"), nil
}

func Load(dir string) (*Source, error) {
	b, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		return nil, err
	}
	var s Source
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	if _, err := Parse(s.URL); err != nil {
		return nil, err
	}
	return &s, nil
}

func Save(dir string, s *Source) error {
	b, _ := json.MarshalIndent(s, "", " ")
	return os.WriteFile(filepath.Join(dir, file), b, 0o600)
}

func Remove(dir string) { os.Remove(filepath.Join(dir, file)) }
