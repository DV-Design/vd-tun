package app

// The direct test: does the foreign exit work from this network without the Russian entry?
//
// On the user's request only (it connects to the Italian server directly, which is what the test is about).
// Each direct path downloads ~1 MB through its own local port: a connect test alone is not enough, because in
// Russian networks a direct connection often passes the handshake and then freezes after 10-15 KB. The best
// path through the Russian entry is measured the same way for comparison. Results are kept per network.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"tunnelapp/internal/selector"
)

// DirectTestURL: a fixed-size download (Cloudflare's speed test), 1 MB.
var DirectTestURL = "https://speed.cloudflare.com/__down?bytes=1000000"

const directTestSize = 1000000

var (
	directStall   = 6 * time.Second  // no new bytes for this long: frozen
	directTimeout = 25 * time.Second // whole download
)

type PathResult struct {
	ID     string  `json:"id"`
	OK     bool    `json:"ok"`    // the whole file came
	Froze  bool    `json:"froze"` // connected, then stopped getting data
	Bytes  int64   `json:"bytes"` // received
	TTFBms int64   `json:"ttfb_ms"`
	Mbps   float64 `json:"mbps"`
	Err    string  `json:"err,omitempty"`
}

// Verdicts.
const (
	DirectWorks       = "works"       // direct works and is about as fast as via Russia, or Russia fails
	DirectSlower      = "slower"      // works, but clearly slower than via Russia
	DirectBlocked     = "blocked"     // connects, then freezes (the usual DPI pattern)
	DirectUnreachable = "unreachable" // no connection at all
	DirectNone        = "none"        // the profile has no direct paths
)

type DirectReport struct {
	Network string       `json:"network"`
	Label   string       `json:"label"`
	At      int64        `json:"at"`
	Verdict string       `json:"verdict"`
	Direct  []PathResult `json:"direct"`
	RU      *PathResult  `json:"ru,omitempty"`
	Best    *PathResult  `json:"best,omitempty"`
	OKCount int          `json:"ok_count"`
	MaxKB   int64        `json:"max_kb_before_freeze"`
}

type directTest struct {
	running atomic.Bool
	done    atomic.Int32
	total   atomic.Int32
	mu      sync.Mutex
	reports map[string]*DirectReport // by network id
}

func (a *App) directPath() string { return filepath.Join(a.dir, "direct-test.json") }

func (a *App) loadDirectReports() {
	a.dt.mu.Lock()
	defer a.dt.mu.Unlock()
	a.dt.reports = map[string]*DirectReport{}
	if b, err := os.ReadFile(a.directPath()); err == nil {
		json.Unmarshal(b, &a.dt.reports)
	}
}

// DirectTestState: running, progress, and the last report for the current network (nil if none).
func (a *App) DirectTestState() (running bool, done, total int, last *DirectReport) {
	a.dt.mu.Lock()
	last = a.dt.reports[a.NetID()]
	a.dt.mu.Unlock()
	return a.dt.running.Load(), int(a.dt.done.Load()), int(a.dt.total.Load()), last
}

// StartDirectTest runs the test in the background; false if one is already running.
func (a *App) StartDirectTest() bool {
	if !a.dt.running.CompareAndSwap(false, true) {
		return false
	}
	go func() {
		defer a.dt.running.Store(false)
		r := a.runDirectTest(a.ctx)
		if r == nil {
			return
		}
		a.applyTestToGuard(r)
		a.dt.mu.Lock()
		a.dt.reports[r.Network] = r
		b, _ := json.MarshalIndent(a.dt.reports, "", " ")
		a.dt.mu.Unlock()
		os.WriteFile(a.directPath(), b, 0o600)
		Logf("direct test (%s): %s, %d of %d paths, best %.1f Mbit/s", r.Label, r.Verdict, r.OKCount, len(r.Direct),
			mbps(r.Best))
	}()
	return true
}

func mbps(p *PathResult) float64 {
	if p == nil {
		return 0
	}
	return p.Mbps
}

func (a *App) runDirectTest(ctx context.Context) *DirectReport {
	if ctx == nil {
		return nil
	}
	nid := a.NetID()
	r := &DirectReport{Network: nid, Label: a.NetLabel(), At: time.Now().Unix()}
	var direct []selector.Variant
	exclude := map[string]bool{}
	for _, v := range a.Sel.Variants() {
		if v.Has("direct-foreign") {
			exclude[v.ID] = true
			if v.Port != 0 {
				direct = append(direct, v)
			}
		}
	}
	if len(direct) == 0 {
		r.Verdict = DirectNone
		return r
	}
	ru := a.Sel.Wave(nid, 1, exclude) // the best path through the Russian entry, for comparison
	a.dt.done.Store(0)
	a.dt.total.Store(int32(len(direct) + len(ru)))
	if len(ru) > 0 {
		if v := a.Sel.Variant(ru[0]); v != nil {
			p := measurePath(ctx, v.ID, v.Port)
			r.RU = &p
		}
		a.dt.done.Add(1)
	}
	// direct paths two at a time (frozen ones take a few seconds each)
	res := make([]PathResult, len(direct))
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for i, v := range direct {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, v selector.Variant) {
			defer wg.Done()
			defer func() { <-sem }()
			res[i] = measurePath(ctx, v.ID, v.Port)
			a.dt.done.Add(1)
		}(i, v)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	r.Direct = res
	froze := 0
	for i := range res {
		p := &res[i]
		if p.OK {
			r.OKCount++
			if r.Best == nil || p.Mbps > r.Best.Mbps {
				r.Best = p
			}
		} else if p.Froze {
			froze++
			if kb := p.Bytes / 1024; kb > r.MaxKB {
				r.MaxKB = kb
			}
		}
	}
	if r.Best != nil { // measured alone: two at a time shared the line
		p := measurePath(ctx, r.Best.ID, portOf(direct, r.Best.ID))
		if p.OK {
			r.Best = &p
		}
	}
	sort.SliceStable(r.Direct, func(i, j int) bool { return r.Direct[i].Mbps > r.Direct[j].Mbps })
	r.Verdict = verdict(r, froze)
	return r
}

func portOf(vs []selector.Variant, id string) int {
	for _, v := range vs {
		if v.ID == id {
			return v.Port
		}
	}
	return 0
}

func verdict(r *DirectReport, froze int) string {
	switch {
	case r.Best != nil && (r.RU == nil || !r.RU.OK || r.Best.Mbps >= 0.7*r.RU.Mbps):
		return DirectWorks
	case r.Best != nil:
		return DirectSlower
	case froze > 0:
		return DirectBlocked
	default:
		return DirectUnreachable
	}
}

// measurePath downloads DirectTestURL (1 MB) through the variant's local SOCKS port.
func measurePath(ctx context.Context, id string, port int) PathResult {
	return measure(ctx, id, port, speedURL(DirectTestURL, directTestSize), directTestSize)
}

// measure downloads size bytes from u through the variant's local SOCKS port, telling a freeze (data stops
// coming) from no connection at all.
func measure(ctx context.Context, id string, port int, u string, size int64) PathResult {
	res := PathResult{ID: id}
	proxy, _ := url.Parse(fmt.Sprintf("socks5h://127.0.0.1:%d", port))
	tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, directTimeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	t0 := time.Now()
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		res.Err = short(err.Error())
		return res
	}
	defer resp.Body.Close()
	res.TTFBms = time.Since(t0).Milliseconds()
	if resp.StatusCode != 200 {
		res.Err = resp.Status
		return res
	}
	var got atomic.Int64
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := resp.Body.Read(buf)
			got.Add(int64(n))
			if err != nil {
				done <- err
				return
			}
		}
	}()
	tStart := time.Now()
	last, lastT := int64(0), time.Now()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			res.Bytes = got.Load()
			res.OK = err == io.EOF && res.Bytes >= size
			if !res.OK {
				res.Froze = res.Bytes > 0 && ctx.Err() != nil
				if err != io.EOF {
					res.Err = short(err.Error())
				}
			}
			if el := time.Since(tStart).Seconds(); res.OK && el > 0 {
				res.Mbps = float64(res.Bytes*8) / el / 1e6
			}
			return res
		case <-tick.C:
			if n := got.Load(); n != last {
				last, lastT = n, time.Now()
			} else if time.Since(lastT) > directStall {
				res.Bytes, res.Froze = n, true
				res.Err = "stalled"
				cancel()
				<-done
				return res
			}
		}
	}
}

func short(s string) string {
	if len(s) > 160 {
		return s[:160]
	}
	return s
}
