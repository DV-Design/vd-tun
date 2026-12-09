package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"tunnelapp/internal/app"
)

func testUI(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	dir = t.TempDir()
	startErr = app.ErrNoProfile // as after a start with no profile yet
	srv := httptest.NewUnstartedServer(nil)
	srv.Start()
	uiAddr = srv.Listener.Addr().String()
	uiKey = newKey()
	srv.Config.Handler = uiHandler()
	return srv, uiKey
}

func do(t *testing.T, req *http.Request) (*http.Response, string) {
	t.Helper()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	return r, string(b)
}

func TestUIAuth(t *testing.T) {
	srv, key := testUI(t)
	defer srv.Close()
	base := srv.URL

	// no key: refused
	r, _ := do(t, mustReq("GET", base+"/", ""))
	if r.StatusCode != 403 {
		t.Fatalf("page without key: %d", r.StatusCode)
	}
	// wrong key
	r, _ = do(t, mustReq("GET", base+"/?k=nope", ""))
	if r.StatusCode != 403 {
		t.Fatalf("wrong key: %d", r.StatusCode)
	}
	// right key: cookie + redirect, then the page
	r, _ = do(t, mustReq("GET", base+"/?k="+key, ""))
	if r.StatusCode != 302 || len(r.Cookies()) != 1 || !r.Cookies()[0].HttpOnly {
		t.Fatalf("key login: %d %v", r.StatusCode, r.Cookies())
	}
	ck := r.Cookies()[0]
	q := mustReq("GET", base+"/", "")
	q.AddCookie(ck)
	r, body := do(t, q)
	if r.StatusCode != 200 || !strings.Contains(body, "VD-TUN") || r.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("page: %d", r.StatusCode)
	}
	q = mustReq("GET", base+"/api/status", "")
	q.AddCookie(ck)
	r, body = do(t, q)
	if r.StatusCode != 200 || !strings.Contains(body, `"state":"noprofile"`) {
		t.Fatalf("status: %d %s", r.StatusCode, body)
	}

	// a foreign Host (DNS rebinding): refused even with the cookie
	q = mustReq("GET", base+"/api/status", "")
	q.AddCookie(ck)
	q.Host = "evil.example:" + port(base)
	if r, _ = do(t, q); r.StatusCode != 403 {
		t.Fatalf("foreign host: %d", r.StatusCode)
	}

	// POST: cookie alone is not enough (a form from a web page could send that)
	post := func(hdr map[string]string, withCookie bool) int {
		q := mustReq("POST", base+"/api/folder", "{}")
		for k, v := range hdr {
			q.Header.Set(k, v)
		}
		if withCookie {
			q.AddCookie(ck)
		}
		r, _ := do(t, q)
		return r.StatusCode
	}
	openThingHook = func(string) {}
	if c := post(map[string]string{"Content-Type": "text/plain"}, true); c != 403 {
		t.Fatalf("text/plain post: %d", c)
	}
	if c := post(map[string]string{"Content-Type": "application/json"}, true); c != 403 {
		t.Fatalf("post without X-VDTUN: %d", c)
	}
	if c := post(map[string]string{"Content-Type": "application/json", "X-VDTUN": "1"}, false); c != 403 {
		t.Fatalf("post without cookie: %d", c)
	}
	if c := post(map[string]string{"Content-Type": "application/json", "X-VDTUN": "1"}, true); c != 200 {
		t.Fatalf("window post: %d", c)
	}
	if c := post(map[string]string{"X-VDTUN-Key": key}, false); c != 200 {
		t.Fatalf("second copy post: %d", c)
	}
	if c := post(map[string]string{"X-VDTUN-Key": "x" + key}, false); c != 403 {
		t.Fatalf("wrong key post: %d", c)
	}
	// GET on an action: refused
	q = mustReq("GET", base+"/api/quit", "")
	q.AddCookie(ck)
	if r, _ = do(t, q); r.StatusCode != 403 {
		t.Fatalf("GET action: %d", r.StatusCode)
	}
}

func TestImportBadLink(t *testing.T) {
	dir = t.TempDir()
	if _, err := importLink("hello"); err == nil {
		t.Fatal("not a link: accepted")
	}
}

func mustReq(method, u, body string) *http.Request {
	r, err := http.NewRequest(method, u, strings.NewReader(body))
	if err != nil {
		panic(err)
	}
	return r
}

func port(u string) string {
	_, p, _ := net.SplitHostPort(strings.TrimPrefix(u, "http://"))
	return p
}

func TestExtractCores(t *testing.T) {
	d := t.TempDir()
	fsys := fstest.MapFS{
		"embedded/" + exeName("sing-box"): {Data: []byte("singbox-v1")},
		"embedded/" + exeName("xray"):     {Data: []byte("xray-v1")},
	}
	p, err := extractCores(fsys, d)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"sing-box": "singbox-v1", "xray": "xray-v1"} {
		b, err := os.ReadFile(p[name])
		if err != nil || string(b) != want {
			t.Fatalf("%s: %q %v", name, b, err)
		}
	}
	// a changed file is put back
	os.WriteFile(p["xray"], []byte("tampered"), 0o700)
	p2, err := extractCores(fsys, d)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p2["xray"]); string(b) != "xray-v1" {
		t.Fatalf("not restored: %q", b)
	}
	// a new version replaces the old folder
	fsys["embedded/"+exeName("xray")] = &fstest.MapFile{Data: []byte("xray-v2")}
	p3, err := extractCores(fsys, d)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(p3["xray"]) == filepath.Dir(p["xray"]) {
		t.Fatal("same folder for a new version")
	}
	if _, err := os.Stat(filepath.Dir(p["xray"])); !os.IsNotExist(err) {
		t.Fatal("old version left behind")
	}
	// missing core: error
	if _, err := extractCores(fstest.MapFS{}, d); err == nil {
		t.Fatal("no cores: no error")
	}
}
