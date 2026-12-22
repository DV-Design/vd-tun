package profile

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const pin = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=" // any 32 bytes, base64

func TestParse(t *testing.T) {
	good := map[string]Link{
		"https://203.0.113.10:8443/abc/vdtun.json":                                                {URL: "https://203.0.113.10:8443/abc/vdtun.json"},
		"  \"https://h.example/p\"  ":                                                               {URL: "https://h.example/p"},
		"vdtun://add?u=https%3A%2F%2Fh.example%2Fp":                                                 {URL: "https://h.example/p"},
		"vdtun://add?u=https%3A%2F%2Fh.example%2Fp&pin=sha256%2F" + pin:                             {URL: "https://h.example/p", Pin: pin},
		"vdtun://add?u=https%3A%2F%2Fh.example%2Fp&pin=47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU": {URL: "https://h.example/p", Pin: pin},
	}
	for in, want := range good {
		got, err := Parse(in)
		if err != nil || got != want {
			t.Errorf("Parse(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	bad := []string{"", "http://h.example/p", "ftp://h/p", "https:///p", "https://user:pw@h.example/p",
		"vdtun://other?u=https%3A%2F%2Fh%2Fp", "vdtun://add?u=http%3A%2F%2Fh%2Fp", "vdtun://add?u=https%3A%2F%2Fh%2Fp&pin=short",
		"hello", strings.Repeat("a", 3000)}
	for _, in := range bad {
		if _, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) accepted", in)
		}
	}
	l := Link{URL: "https://h.example/p?x=1", Pin: pin}
	if back, err := Parse(l.String()); err != nil || back != l {
		t.Fatalf("round trip: %+v %v", back, err)
	}
}

func server(t *testing.T, h http.HandlerFunc) (*httptest.Server, Link) {
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	return s, Link{URL: s.URL + "/p", Pin: PinOf(s.Certificate())}
}

func TestFetchPinnedWithETag(t *testing.T) {
	_, l := server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Write([]byte(" {\"x\":1}\n"))
	})
	body, tag, err := Fetch(context.Background(), l, nil, "")
	if err != nil || string(body) != `{"x":1}` || tag != `"v1"` {
		t.Fatalf("first fetch: %q %q %v", body, tag, err)
	}
	if _, tag2, err := Fetch(context.Background(), l, nil, tag); !errors.Is(err, ErrNotModified) || tag2 != tag {
		t.Fatalf("second fetch should be 304: %v", err)
	}
}

func TestFetchRefusals(t *testing.T) {
	_, l := server(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			w.Write(make([]byte, MaxBody+10))
		case "/redirect":
			http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
		default:
			w.Write([]byte("ok"))
		}
	})
	ctx := context.Background()
	if _, _, err := Fetch(ctx, Link{URL: l.URL}, nil, ""); err == nil {
		t.Error("self-signed certificate accepted without a pin")
	}
	if _, _, err := Fetch(ctx, Link{URL: l.URL, Pin: pin}, nil, ""); err == nil {
		t.Error("certificate with another key accepted")
	}
	base := strings.TrimSuffix(l.URL, "/p")
	if _, _, err := Fetch(ctx, Link{URL: base + "/big", Pin: l.Pin}, nil, ""); err == nil {
		t.Error("oversized profile accepted")
	}
	if _, _, err := Fetch(ctx, Link{URL: base + "/redirect", Pin: l.Pin}, nil, ""); err == nil {
		t.Error("redirect followed")
	}
}

func TestSaveLoadPrivate(t *testing.T) {
	d := t.TempDir()
	s := &Source{Link: Link{URL: "https://h.example/p", Pin: pin}, ETag: `"e"`}
	if err := Save(d, s); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(d, file))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("source.json mode %v", st.Mode())
	}
	got, err := Load(d)
	if err != nil || *got != *s {
		t.Fatalf("load: %+v %v", got, err)
	}
	Remove(d)
	if _, err := Load(d); err == nil {
		t.Fatal("still there after Remove")
	}
}

// The first TLS message must fit into one packet: mobile operators in Russia let only the first one through.
func TestHelloFitsOnePacket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	n := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		h := make([]byte, 5)
		io.ReadFull(c, h)
		n <- 5 + int(h[3])<<8 + int(h[4])
	}()
	go (Link{URL: "https://x", Pin: "x"}).HTTPClient(nil).Get("https://" + ln.Addr().String() + "/")
	if got := <-n; got > 1200 {
		t.Fatalf("hello is %d bytes", got)
	}
}
