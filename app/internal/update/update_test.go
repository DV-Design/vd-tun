package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"tunnelapp/internal/profile"
)

func manifest(t *testing.T, key ed25519.PrivateKey, in Info) []byte {
	data, _ := json.Marshal(in)
	m := map[string]interface{}{"version": in.Version, "signed": signed{Format: Format,
		Payload: base64.StdEncoding.EncodeToString(data), Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(key, data))}}
	b, _ := json.Marshal(m)
	return b
}

func rig(t *testing.T, pkg []byte, announced []byte) (Source, ed25519.PrivateKey) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	sum := sha256.Sum256(announced)
	man := manifest(t, key, Info{Format: Format, Version: "1.2.0",
		Files: map[string]File{Windows: {Size: int64(len(announced)), SHA256: hex.EncodeToString(sum[:])}}})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dl/manifest.json":
			w.Write(man)
		case "/dl/" + Windows:
			w.Write(pkg)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	l := profile.Link{URL: srv.URL + "/sub/token", Pin: profile.PinOf(srv.Certificate())}
	return Source{Link: l, PubKey: pub}, key
}

func TestCheckAndDownload(t *testing.T) {
	pkg := []byte("new build of the app")
	s, _ := rig(t, pkg, pkg)
	in, err := s.Check(context.Background())
	if err != nil || in.Version != "1.2.0" {
		t.Fatalf("check: %v %+v", err, in)
	}
	dst := filepath.Join(t.TempDir(), "new.exe")
	var got int64
	if err := s.Download(context.Background(), in, Windows, dst, func(d, _ int64) { got = d }); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != string(pkg) || got != int64(len(pkg)) {
		t.Fatalf("downloaded %q, progress %d", b, got)
	}
	if err := s.Download(context.Background(), in, Mac, dst, nil); err == nil {
		t.Fatal("a package not in the manifest downloaded")
	}
}

func TestTamperedFileRejected(t *testing.T) {
	s, _ := rig(t, []byte("evil build of the app"), []byte("real build of the app"))
	in, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "new.exe")
	if err := s.Download(context.Background(), in, Windows, dst, nil); err == nil {
		t.Fatal("file not matching the signed hash accepted")
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("rejected file left in place")
	}
}

func TestWrongKeyOrPinRejected(t *testing.T) {
	s, _ := rig(t, []byte("x"), []byte("x"))
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	s2 := s
	s2.PubKey = other
	if _, err := s2.Check(context.Background()); err == nil {
		t.Fatal("manifest signed by another key accepted")
	}
	s3 := s
	s3.Link.Pin = base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := s3.Check(context.Background()); err == nil {
		t.Fatal("server with another key accepted")
	}
	if _, err := Verify([]byte(`{"version":"9.9.9"}`), s.PubKey); err == nil {
		t.Fatal("unsigned manifest accepted")
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"0.3.7", "0.3.6", true}, {"0.3.6", "0.3.7", false}, {"0.3.10", "0.3.9", true}, {"0.4", "0.3.9", true},
		{"0.3.7", "0.3.7", false}, {"0.3.7.1", "0.3.7", true}, {"x", "0.1", false}, {"0.1", "dev", true}} {
		if Newer(c.a, c.b) != c.want {
			t.Fatalf("Newer(%s, %s) != %v", c.a, c.b, c.want)
		}
	}
}
