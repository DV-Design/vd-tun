package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"tunnelapp/internal/profile"
)

// profileServer serves whatever bundle is stored, with an ETag, behind a pinned TLS certificate.
type profileServer struct {
	body atomic.Value
	hits atomic.Int32
	n304 atomic.Int32
	link string
}

func newProfileServer(t *testing.T) *profileServer {
	ps := &profileServer{}
	ps.body.Store([]byte("nothing"))
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ps.hits.Add(1)
		b := ps.body.Load().([]byte)
		tag := `"` + base64.RawURLEncoding.EncodeToString(b[len(b)-12:]) + `"`
		if r.Header.Get("If-None-Match") == tag {
			ps.n304.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", tag)
		w.Write(b)
	}))
	t.Cleanup(s.Close)
	ps.link = profile.Link{URL: s.URL + "/tok/vdtun.json", Pin: profile.PinOf(s.Certificate())}.String()
	return ps
}

func signed(priv ed25519.PrivateKey, user string, version int64, status string, variants int) []byte {
	vs := []map[string]interface{}{}
	for i := 0; i < variants; i++ {
		vs = append(vs, map[string]interface{}{"id": "v", "tags": []string{"ru-entry"},
			"singbox": map[string]interface{}{"type": "vless"}})
	}
	p := map[string]interface{}{"format": "tunnelctl/1", "version": version, "issued": time.Now().Unix(),
		"expires": time.Now().Add(time.Hour).Unix(), "user": user, "variants": vs, "status": status,
		"notice": map[string]string{"en": "Paused", "ru": "Пауза"}}
	data, _ := json.Marshal(p)
	b, _ := json.Marshal(map[string]string{"format": "tunnelctl/2", "payload": base64.StdEncoding.EncodeToString(data),
		"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data))})
	return b
}

func TestNoProfile(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := New(Config{PubKey: pub, StateDir: t.TempDir()}); !errors.Is(err, ErrNoProfile) {
		t.Fatalf("want ErrNoProfile, got %v", err)
	}
}

func TestImport(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ps := newProfileServer(t)
	dir := t.TempDir()

	ps.body.Store(signed(priv, "ann", 5, "", 1))
	pl, err := Import(dir, pub, ps.link, nil)
	if err != nil || pl.User != "ann" || pl.Version != 5 {
		t.Fatalf("import: %+v %v", pl, err)
	}
	src, err := profile.Load(dir)
	if err != nil || src.ETag == "" {
		t.Fatalf("link not kept: %+v %v", src, err)
	}
	// same user, older: refused; another user: replaces
	ps.body.Store(signed(priv, "ann", 4, "", 1))
	if _, err := Import(dir, pub, ps.link, nil); err == nil {
		t.Fatal("older profile of the same user accepted")
	}
	ps.body.Store(signed(priv, "bob", 1, "", 1))
	if pl, err := Import(dir, pub, ps.link, nil); err != nil || pl.User != "bob" {
		t.Fatalf("other user: %v", err)
	}
	// switched off, forged, not a link
	ps.body.Store(signed(priv, "bob", 2, "suspended", 0))
	if _, err := Import(dir, pub, ps.link, nil); err == nil {
		t.Fatal("suspended profile imported")
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	ps.body.Store(signed(other, "bob", 9, "", 1))
	if _, err := Import(dir, pub, ps.link, nil); err == nil {
		t.Fatal("forged profile imported")
	}
	if _, err := Import(dir, pub, "https://plain.example/x", nil); err == nil {
		t.Fatal("unreachable link imported")
	}
}

// A suspended profile runs without paths, shows the notice, keeps asking (with the ETag) and obeys a revocation.
func TestSuspendedThenRevoked(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ps := newProfileServer(t)
	dir := t.TempDir()
	ps.body.Store(signed(priv, "ann", 5, "", 1))
	if _, err := Import(dir, pub, ps.link, nil); err != nil {
		t.Fatal(err)
	}
	// written directly: Import refuses switched-off profiles, but a running app may receive one
	os.WriteFile(filepath.Join(dir, "bundle.json"), signed(priv, "ann", 6, "suspended", 0), 0o600)
	a, err := New(Config{PubKey: pub, StateDir: dir, Listen: freeLocal(t)})
	if err != nil {
		t.Fatalf("suspended profile must start (without paths): %v", err)
	}
	a.SetLang("ru")
	if st, user, n := a.Profile(); st != "suspended" || user != "ann" || n != "Пауза" {
		t.Fatalf("profile: %s %s %q", st, user, n)
	}
	ps.body.Store(signed(priv, "ann", 6, "suspended", 0))
	a.RefreshNow() // fetches once (ETag kept from import differs)
	a.RefreshNow() // unchanged: answered 304
	if ps.n304.Load() == 0 {
		t.Fatal("ETag not used")
	}
	ps.body.Store(signed(priv, "ann", 7, "revoked", 0))
	a.RefreshNow()
	if st, _, _ := a.Profile(); st != "revoked" {
		t.Fatalf("not revoked: %s", st)
	}
	if _, err := profile.Load(dir); err == nil {
		t.Fatal("link kept after revocation")
	}
	// a restart, even with an older bundle shipped beside the app, does not bring the profile back
	old := filepath.Join(t.TempDir(), "shipped.json")
	os.WriteFile(old, signed(priv, "ann", 5, "", 1), 0o600)
	if _, err := New(Config{Bundle: old, PubKey: pub, StateDir: dir}); !errors.Is(err, ErrNoProfile) {
		t.Fatalf("revoked profile came back: %v", err)
	}
}

// freeLocal: a loopback address nobody listens on (the app's own proxy is not running in these tests).
func freeLocal(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}
