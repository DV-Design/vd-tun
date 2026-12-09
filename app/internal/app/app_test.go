package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tunnelapp/internal/front"
)

func TestStatusOnlyForLoopbackHost(t *testing.T) {
	h := localOnly("127.0.0.1:9091", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	cases := []struct {
		host, method string
		code         int
	}{
		{"127.0.0.1:9091", "GET", 200}, {"localhost:9091", "GET", 200},
		{"evil.example:9091", "GET", 403}, // DNS rebinding
		{"127.0.0.1:9092", "GET", 403}, {"127.0.0.1:9091", "POST", 405},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, "/status", nil)
		r.Host = c.host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.code {
			t.Errorf("%s %s: %d, want %d", c.method, c.host, w.Code, c.code)
		}
		if c.code == 200 && (w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("Content-Security-Policy") == "") {
			t.Error("security headers missing")
		}
	}
}

func TestTelemetryHasNoHostnamesAndIsPrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "t.jsonl")
	tel := &telemetry{path: p}
	tel.emit(front.Event{"ev": "race_win", "v": "ru-a", "port": 443})
	b, _ := os.ReadFile(p)
	var ev map[string]interface{}
	if err := json.Unmarshal(b, &ev); err != nil || ev["t"] == nil {
		t.Fatalf("telemetry line %q", b)
	}
	if strings.Contains(string(b), "host") {
		t.Fatal("telemetry mentions a host")
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("telemetry file mode %v", st.Mode())
	}
}

func TestStatusPageEscapesData(t *testing.T) {
	if strings.Contains(statusHTML, "innerHTML") {
		t.Fatal("status page builds HTML from data; use textContent")
	}
}
