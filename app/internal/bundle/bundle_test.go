package bundle

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

func key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func sign(t *testing.T, priv ed25519.PrivateKey, p map[string]interface{}) []byte {
	data, _ := json.Marshal(p)
	d := map[string]string{"format": Format, "payload": base64.StdEncoding.EncodeToString(data),
		"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data))}
	b, _ := json.Marshal(d)
	return b
}

func payload(version int64, expires time.Time) map[string]interface{} {
	return map[string]interface{}{"format": PayloadFormat, "version": version, "issued": time.Now().Unix(),
		"expires": expires.Unix(), "user": "t",
		"variants": []map[string]interface{}{{"id": "v1", "tags": []string{"ru-entry"},
			"singbox": map[string]interface{}{"type": "vless"}}}}
}

func TestVerifyOK(t *testing.T) {
	pub, priv := key(t)
	p, err := Verify(sign(t, priv, payload(3, time.Now().Add(time.Hour))), pub)
	if err != nil {
		t.Fatal(err)
	}
	if p.Version != 3 || len(p.Variants) != 1 || !p.Variants[0].HasCore("singbox") || p.Variants[0].HasCore("xray") {
		t.Fatalf("payload: %+v", p)
	}
	if !p.Variants[0].Has("ru-entry") || p.Variants[0].Has("direct-foreign") {
		t.Fatal("tags")
	}
}

func TestVerifyRejects(t *testing.T) {
	pub, priv := key(t)
	otherPub, _ := key(t)
	good := sign(t, priv, payload(1, time.Now().Add(time.Hour)))

	if _, err := Verify(good, otherPub); err == nil {
		t.Error("accepted a bundle signed by another key")
	}
	// payload changed after signing
	var d map[string]string
	json.Unmarshal(good, &d)
	data, _ := base64.StdEncoding.DecodeString(d["payload"])
	d["payload"] = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(data), `"version":1`, `"version":9`, 1)))
	tampered, _ := json.Marshal(d)
	if _, err := Verify(tampered, pub); err == nil {
		t.Error("accepted a tampered payload")
	}
	// wrong outer / inner format
	d2 := map[string]string{}
	json.Unmarshal(good, &d2)
	d2["format"] = "tunnelctl/1"
	b, _ := json.Marshal(d2)
	if _, err := Verify(b, pub); err == nil {
		t.Error("accepted unknown format")
	}
	pl := payload(1, time.Now().Add(time.Hour))
	pl["format"] = "x"
	if _, err := Verify(sign(t, priv, pl), pub); err == nil {
		t.Error("accepted unknown payload format")
	}
	// no variants
	pl = payload(1, time.Now().Add(time.Hour))
	pl["variants"] = []interface{}{}
	if _, err := Verify(sign(t, priv, pl), pub); err == nil {
		t.Error("accepted empty variant list")
	}
	// garbage
	for _, g := range []string{"", "{", `{"format":"tunnelctl/2","payload":"!!","sig":"x"}`} {
		if _, err := Verify([]byte(g), pub); err == nil {
			t.Errorf("accepted %q", g)
		}
	}
}

func TestExpiry(t *testing.T) {
	pub, priv := key(t)
	old := sign(t, priv, payload(1, time.Now().Add(-time.Hour)))
	if _, err := Verify(old, pub); err != ErrExpired {
		t.Fatalf("want ErrExpired, got %v", err)
	}
	p, err := VerifyAllowExpired(old, pub)
	if err != nil || !p.Expired() {
		t.Fatalf("allow expired: %v", err)
	}
}

func TestParsePublicKey(t *testing.T) {
	pub, _ := key(t)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	pk, err := ParsePublicKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if err != nil || !pk.Equal(pub) {
		t.Fatal(err)
	}
	if _, err := ParsePublicKey([]byte("nope")); err == nil {
		t.Error("parsed garbage")
	}
}

func TestStatus(t *testing.T) {
	pub, priv := key(t)
	exp := time.Now().Add(time.Hour)
	p := payload(5, exp)
	p["status"] = "suspended"
	p["notice"] = map[string]string{"ru": "пауза"}
	got, err := Verify(sign(t, priv, p), pub)
	if err != nil || got.Active() || len(got.Variants) != 0 || got.Notice["ru"] != "пауза" {
		t.Fatalf("suspended: %+v %v (paths must be dropped)", got, err)
	}
	p = payload(6, exp)
	p["status"] = "revoked"
	p["variants"] = []interface{}{}
	if got, err := Verify(sign(t, priv, p), pub); err != nil || got.Status != StatusRevoked {
		t.Fatalf("revoked without paths: %v", err)
	}
	p = payload(7, exp)
	p["status"] = "whatever"
	if _, err := Verify(sign(t, priv, p), pub); err == nil {
		t.Fatal("unknown status accepted")
	}
	p = payload(8, exp)
	p["variants"] = []interface{}{}
	if _, err := Verify(sign(t, priv, p), pub); err == nil {
		t.Fatal("active profile without paths accepted")
	}
	if a, _ := Verify(sign(t, priv, payload(9, exp)), pub); !a.Active() {
		t.Fatal("no status means active")
	}
}
