package app

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"tunnelapp/internal/sysproxy"
)

// socks5: a minimal no-auth SOCKS5 CONNECT server that dials the requested address.
func socks5(t *testing.T) int { return socksLimit(t, nil) }

// socksLimit: the same; with limit set, at most *limit bytes go back to the client, then the flow stops
// (a DPI freeze). The limit can be changed while it runs (a path that starts freezing).
func socksLimit(t *testing.T, limit *atomic.Int64) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b := make([]byte, 262)
				if _, err := io.ReadFull(c, b[:2]); err != nil {
					return
				}
				io.ReadFull(c, b[:b[1]])
				c.Write([]byte{5, 0})
				io.ReadFull(c, b[:4])
				var host string
				switch b[3] {
				case 1:
					io.ReadFull(c, b[:4])
					host = net.IP(b[:4]).String()
				case 3:
					io.ReadFull(c, b[:1])
					n := int(b[0])
					io.ReadFull(c, b[:n])
					host = string(b[:n])
				default:
					return
				}
				io.ReadFull(c, b[:2])
				port := binary.BigEndian.Uint16(b[:2])
				up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
				if err != nil {
					c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				go func() { io.Copy(up, c); up.Close() }()
				if limit == nil || limit.Load() <= 0 {
					io.Copy(c, up)
					return
				}
				io.CopyN(c, up, limit.Load())
				time.Sleep(30 * time.Second) // frozen: nothing more comes
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestMeasurePath(t *testing.T) {
	directStall = 700 * time.Millisecond
	full := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, directTestSize))
	}))
	defer full.Close()
	frozen := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(directTestSize))
		w.Write(make([]byte, 14<<10)) // what DPI lets through before it stops the flow
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	defer frozen.Close()
	sp := socks5(t)
	ctx := context.Background()

	DirectTestURL = full.URL
	if p := measurePath(ctx, "ok", sp); !p.OK || p.Froze || p.Bytes != directTestSize || p.Mbps <= 0 {
		t.Fatalf("full download: %+v", p)
	}
	DirectTestURL = frozen.URL
	if p := measurePath(ctx, "frozen", sp); p.OK || !p.Froze || p.Bytes < 10<<10 || p.Bytes > 20<<10 {
		t.Fatalf("frozen: %+v", p)
	}
	// nothing listens on the variant port: no connection
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	dp := dead.Addr().(*net.TCPAddr).Port
	dead.Close()
	if p := measurePath(ctx, "dead", dp); p.OK || p.Froze || p.Err == "" {
		t.Fatalf("dead: %+v", p)
	}
}

func TestVerdict(t *testing.T) {
	fast, slow := &PathResult{OK: true, Mbps: 40}, &PathResult{OK: true, Mbps: 5}
	ru := &PathResult{OK: true, Mbps: 20}
	for _, c := range []struct {
		r     DirectReport
		froze int
		want  string
	}{
		{DirectReport{Best: fast, RU: ru}, 0, DirectWorks},
		{DirectReport{Best: slow, RU: ru}, 0, DirectSlower},
		{DirectReport{Best: slow, RU: &PathResult{}}, 0, DirectWorks}, // via Russia failed
		{DirectReport{Best: slow}, 0, DirectWorks},
		{DirectReport{RU: ru}, 3, DirectBlocked},
		{DirectReport{RU: ru}, 0, DirectUnreachable},
	} {
		if got := verdict(&c.r, c.froze); got != c.want {
			t.Errorf("%+v froze %d: %s, want %s", c.r, c.froze, got, c.want)
		}
	}
}

func TestSpeedURLFromProfile(t *testing.T) {
	defer sysproxy.SetSpeedURL("")
	if speedURL("https://own/x", 5) != "https://own/x" {
		t.Fatal("without a profile template the app's URL is used")
	}
	sysproxy.SetSpeedURL("https://speed.example/down?bytes={bytes}")
	if u := speedURL("https://own/x", 200000); u != "https://speed.example/down?bytes=200000" {
		t.Fatalf("template: %s", u)
	}
}
