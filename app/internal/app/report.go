package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"tunnelapp/internal/front"
	"tunnelapp/internal/version"
)

// Anonymous summary (on by default since 0.3.11; the switch is in the advanced settings): per kind of network and per path, how many checks passed or
// failed, how long they took, how many flows froze and how many races every path lost. It tells us how the paths work
// in real Russian networks, which our own checks from a datacenter cannot see.
// Never in it: addresses, sites, network names or ids, the profile token. On a phone the kind of a mobile network is
// the operator's public code (MCC-MNC, e.g. 250-01); a Wi-Fi or a computer's network is just "wifi" / "desktop".
// It goes to the profile's server at most every 6 hours (the time of the last one is kept over restarts), directly first (that server is in Russia, so it can tell the
// operator from where the report came and forget the address at once), then through the tunnel.

const (
	reportEvery   = 6 * time.Hour
	reportPath    = "/vdtun-report"
	reportMaxRows = 200
	shareFile     = "share_stats"
	sentFile      = "share_sent" // its modification time = the last summary sent
)

type reportRow struct {
	OK       int   `json:"ok,omitempty"`
	Fail     int   `json:"fail,omitempty"`
	TTFBms   int64 `json:"ttfb_ms,omitempty"` // sum over OK checks
	Freeze   int   `json:"freeze,omitempty"`
	RaceFail int   `json:"race_fail,omitempty"`
}

type reportAgg struct {
	mu       sync.Mutex
	since    time.Time
	rows     map[[2]string]*reportRow // (network kind, path id)
	connFail map[string]int           // network kind -> flows no path could carry
}

func newReportAgg() *reportAgg {
	return &reportAgg{since: time.Now(), rows: map[[2]string]*reportRow{}, connFail: map[string]int{}}
}

// netKind: what kind of network a network id is, without anything that identifies it.
func netKind(nid string) string {
	switch {
	case strings.HasPrefix(nid, "cell|"):
		code := strings.TrimPrefix(nid, "cell|")
		if len(code) >= 5 && len(code) <= 6 && strings.Trim(code, "0123456789") == "" {
			return "cell:" + code
		}
		return "cell"
	case strings.HasPrefix(nid, "wifi|"):
		return "wifi"
	case strings.HasPrefix(nid, "net|"):
		return "other"
	}
	return "desktop"
}

func (r *reportAgg) add(nid string, ev front.Event) {
	kind, _ := ev["ev"].(string)
	if kind != "probe" && kind != "freeze" && kind != "race_fail" && kind != "conn_failed" {
		return
	}
	nk := netKind(nid)
	r.mu.Lock()
	defer r.mu.Unlock()
	if kind == "conn_failed" {
		r.connFail[nk]++
		return
	}
	vid, _ := ev["v"].(string)
	if vid == "" || len(vid) > 64 {
		return
	}
	k := [2]string{nk, vid}
	row := r.rows[k]
	if row == nil {
		if len(r.rows) >= reportMaxRows {
			return
		}
		row = &reportRow{}
		r.rows[k] = row
	}
	switch kind {
	case "probe":
		if ok, _ := ev["ok"].(bool); ok {
			row.OK++
			if ms, ok := ev["ttfb_ms"].(int64); ok {
				row.TTFBms += ms
			}
		} else {
			row.Fail++
		}
	case "freeze":
		row.Freeze++
	case "race_fail":
		row.RaceFail++
	}
}

type reportBody struct {
	V        string                           `json:"v"`
	OS       string                           `json:"os"`
	Mode     string                           `json:"mode"`
	Period   int64                            `json:"period_s"`
	Nets     map[string]map[string]*reportRow `json:"nets"`      // network kind -> path id -> counts
	ConnFail map[string]int                   `json:"conn_fail"` // network kind -> flows no path could carry
}

// take: the summary so far, and a fresh start; nil when there is nothing to tell.
func (r *reportAgg) take(mode string) *reportBody {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.rows) == 0 && len(r.connFail) == 0 {
		return nil
	}
	b := &reportBody{V: version.Version, OS: reportOS(), Mode: mode, Period: int64(time.Since(r.since).Seconds()),
		Nets: map[string]map[string]*reportRow{}, ConnFail: r.connFail}
	for k, row := range r.rows {
		if b.Nets[k[0]] == nil {
			b.Nets[k[0]] = map[string]*reportRow{}
		}
		b.Nets[k[0]][k[1]] = row
	}
	r.rows, r.connFail, r.since = map[[2]string]*reportRow{}, map[string]int{}, time.Now()
	return b
}

// putBack: a summary that could not be sent is added to the next one.
func (r *reportAgg) putBack(b *reportBody) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.since = r.since.Add(-time.Duration(b.Period) * time.Second)
	for nk, rows := range b.Nets {
		for vid, x := range rows {
			k := [2]string{nk, vid}
			row := r.rows[k]
			if row == nil {
				row = &reportRow{}
				r.rows[k] = row
			}
			row.OK += x.OK
			row.Fail += x.Fail
			row.TTFBms += x.TTFBms
			row.Freeze += x.Freeze
			row.RaceFail += x.RaceFail
		}
	}
	for nk, n := range b.ConnFail {
		r.connFail[nk] += n
	}
}

func reportOS() string {
	if runtime.GOOS == "linux" && os.Getenv("ANDROID_ROOT") != "" {
		return "android"
	}
	return runtime.GOOS
}

// ShareStatsIn: whether the anonymous summary is sent: yes, unless the user turned it off; kept in the state folder, so
// the choice can be made while the app is not running.
func ShareStatsIn(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, shareFile))
	if err != nil {
		return errors.Is(err, os.ErrNotExist) // the choice cannot be read: do not send
	}
	return strings.TrimSpace(string(b)) != "off"
}

func SetShareStatsIn(dir string, on bool) {
	v := "off\n"
	if on {
		v = "on\n"
	}
	if err := os.WriteFile(filepath.Join(dir, shareFile), []byte(v), 0o600); err != nil {
		Logf("anonymous summary: the choice was not saved: %v", err)
	}
}

func (a *App) ShareStats() bool { return ShareStatsIn(a.dir) }

func (a *App) SetShareStats(on bool) {
	SetShareStatsIn(a.dir, on)
	if !on {
		a.rep.take("") // what was gathered so far is dropped, not sent later
	}
	Logf("anonymous summary: %v", on)
}

func (a *App) reportLoop(ctx context.Context) {
	for sleep(ctx, 10*time.Minute) {
		if !a.ShareStats() {
			a.rep.take("")
			continue
		}
		if a.reportDue() {
			a.sendReport(ctx)
		}
	}
}

// reportDue: 6 hours since the last summary that was sent, also by an earlier run of the app: people who turn the VPN on
// for an hour are counted too.
func (a *App) reportDue() bool {
	st, err := os.Stat(filepath.Join(a.dir, sentFile))
	return err != nil || time.Since(st.ModTime()) >= reportEvery || time.Until(st.ModTime()) > time.Minute
}

func (a *App) sendReport(ctx context.Context) {
	b := a.rep.take(a.Mode())
	if b == nil {
		return
	}
	a.mu.Lock()
	src := a.src
	a.mu.Unlock()
	if src == nil {
		return // a bundle given as a file: no server of ours to tell
	}
	u, err := url.Parse(src.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return
	}
	target := (&url.URL{Scheme: "https", Host: u.Host, Path: reportPath}).String()
	body, _ := json.Marshal(b)
	self, _ := url.Parse("socks5h://" + a.cfg.Listen)
	for _, via := range []*url.URL{nil, self} {
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		req, _ := http.NewRequestWithContext(c, "POST", target, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := src.Link.HTTPClient(via).Do(req)
		if resp != nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
		}
		cancel()
		if err == nil && resp.StatusCode/100 == 2 {
			os.WriteFile(filepath.Join(a.dir, sentFile), nil, 0o600)
			os.Chtimes(filepath.Join(a.dir, sentFile), time.Now(), time.Now())
			Logf("anonymous summary sent (%d bytes, %s)", len(body), map[bool]string{true: "direct", false: "through the tunnel"}[via == nil])
			return
		}
	}
	a.rep.putBack(b)
	Logf("anonymous summary not sent, kept for the next try")
}

// ReportPreview: exactly what the next summary would contain (for the user who wants to see it).
func (a *App) ReportPreview() string {
	a.rep.mu.Lock()
	nets := map[string]map[string]*reportRow{}
	for k, row := range a.rep.rows {
		if nets[k[0]] == nil {
			nets[k[0]] = map[string]*reportRow{}
		}
		c := *row
		nets[k[0]][k[1]] = &c
	}
	cf := map[string]int{}
	for k, n := range a.rep.connFail {
		cf[k] = n
	}
	since := a.rep.since
	a.rep.mu.Unlock()
	b, _ := json.MarshalIndent(reportBody{V: version.Version, OS: reportOS(), Mode: a.Mode(),
		Period: int64(time.Since(since).Seconds()), Nets: nets, ConnFail: cf}, "", " ")
	return string(b)
}
