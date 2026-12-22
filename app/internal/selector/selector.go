// Package selector learns, per network, which path variants work and ranks them for racing.
//
// Per (network, variant): discounted success/failure counts (Beta posterior that fades toward the prior with a
// half-life - blocking changes), latency EWMA, failures in a row (cooldown), freezes with the byte count at
// which the flow stopped. Ranking: Thompson sample x latency factor, in tiers that a race never mixes:
// healthy / demoted (foreign-direct in a network with the freeze threshold, or froze twice recently) / cooling.
// Foreign-direct variants are skipped entirely unless the user allowed them.
package selector

import (
	"encoding/json"
	"math"
	"math/rand/v2"
	"os"
	"sort"
	"sync"
	"time"
)

type Variant struct {
	ID    string
	Tags  []string
	Prior [2]float64
	Port  int
	Core  string
	Via   bool // through one of the app's own carriers
	// Second (0.4.6): the first reserve. It joins the race as soon as the first wave of a connection has failed, goes
	// before the other reserves, and is checked now and then, so that its state in a network is known beforehand.
	Second bool
}

func (v *Variant) Has(t string) bool {
	for _, x := range v.Tags {
		if x == t {
			return true
		}
	}
	return false
}

type Arm struct {
	A, B      float64
	T         float64 // unix seconds of last decay
	Lat       float64 // seconds; 0 = unknown
	FailsRow  int
	CoolUntil float64
	// BurstUntil: the pause after a burst of freezes; a check that passes does not end it.
	BurstUntil float64 `json:",omitempty"`
	Wins       int
	Losses     int
	LastOK     float64
	LastFail   float64
}

type Freeze struct {
	T       float64  `json:"t"`
	V       string   `json:"v"`
	Bytes   int64    `json:"bytes"`
	Records int      `json:"records"`
	Age     float64  `json:"age"`
	Tags    []string `json:"tags"`
}

type Net struct {
	Label   string          `json:"label"`
	Seen    float64         `json:"seen"`
	Freezes []Freeze        `json:"freezes"`
	Arms    map[string]*Arm `json:"arms"`
	// Direct paths found broken in this network (unix seconds; 0 = not): they all go to the last tier, used only
	// if nothing else works, until a check at DirectRecheck finds them working again.
	DirectDown    float64 `json:"direct_down,omitempty"`
	DirectRecheck float64 `json:"direct_recheck,omitempty"`
	DirectWhy     string  `json:"direct_why,omitempty"`
	// DirectOK: when direct paths were last found working here. Until a check finds them working, a network's
	// direct paths are used only as a last resort.
	DirectOK float64 `json:"direct_ok,omitempty"`
	// DirectRated: when the speed of direct paths was last compared with the way via Russia; DirectFast: not slower,
	// so they go first (0.4.0).
	DirectRated float64 `json:"direct_rated,omitempty"`
	DirectFast  bool    `json:"direct_fast,omitempty"`
}

type Selector struct {
	mu       sync.Mutex
	Policy   Policy
	variants map[string]*Variant
	order    []string
	nets     map[string]*Net
	path     string
	boost    bool               // the connection made by the server is up and checked
	checked  map[string]float64 // network + second path -> its last check
	hold     bool               // no network: failures are not counted
}

func now() float64 { return float64(time.Now().UnixNano()) / 1e9 }

func New(vs []*Variant, p Policy, statePath string) *Selector {
	s := &Selector{Policy: p, nets: map[string]*Net{}, path: statePath, checked: map[string]float64{}}
	s.SetVariants(vs)
	s.load()
	return s
}

func (s *Selector) SetVariants(vs []*Variant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.variants = map[string]*Variant{}
	s.order = nil
	for _, v := range vs {
		s.variants[v.ID] = v
		s.order = append(s.order, v.ID)
	}
}

func (s *Selector) Variant(id string) *Variant {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.variants[id]
}

// Variants: all variants in profile order (copies).
func (s *Selector) Variants() []Variant {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Variant, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, *s.variants[id])
	}
	return out
}

// ---- persistence

func (s *Selector) load() {
	b, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var d struct {
		Nets map[string]*Net `json:"nets"`
	}
	if json.Unmarshal(b, &d) == nil && d.Nets != nil {
		for _, n := range d.Nets {
			if n.Arms == nil {
				n.Arms = map[string]*Arm{}
			}
		}
		s.nets = d.Nets
	}
}

func (s *Selector) Save() error {
	s.mu.Lock()
	for _, n := range s.nets {
		if len(n.Freezes) > 200 {
			n.Freezes = n.Freezes[len(n.Freezes)-200:]
		}
	}
	b, err := json.Marshal(map[string]interface{}{"nets": s.nets})
	s.mu.Unlock()
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// ---- state (callers hold mu)

func (s *Selector) net(nid string) *Net {
	n := s.nets[nid]
	if n == nil {
		n = &Net{Arms: map[string]*Arm{}}
		s.nets[nid] = n
	}
	n.Seen = now()
	return n
}

func (s *Selector) prior(vid string) [2]float64 {
	if v := s.variants[vid]; v != nil && v.Prior[0] > 0 {
		return v.Prior
	}
	return [2]float64{1, 1}
}

func (s *Selector) arm(nid, vid string) *Arm {
	n := s.net(nid)
	a := n.Arms[vid]
	pr := s.prior(vid)
	if a == nil {
		a = &Arm{A: pr[0], B: pr[1], T: now()}
		n.Arms[vid] = a
	}
	t := now()
	f := math.Pow(0.5, (t-a.T)/s.Policy.HalfLife.Seconds())
	a.A = pr[0] + (a.A-pr[0])*f
	a.B = pr[1] + (a.B-pr[1])*f
	a.T = t
	return a
}

func (s *Selector) Touch(nid, label string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, known := s.nets[nid]
	n := s.net(nid)
	if label != "" {
		n.Label = label
	}
	return known
}

// ---- outcomes

func (s *Selector) Success(nid, vid string, lat time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.arm(nid, vid)
	a.A++
	a.Wins++
	a.FailsRow = 0
	a.LastOK = now()
	a.CoolUntil = a.BurstUntil // it works: the pause for failures is over, the one for freezes is not (a small check passes there too)
	l := lat.Seconds()
	if a.Lat == 0 {
		a.Lat = l
	} else {
		a.Lat = 0.7*a.Lat + 0.3*l
	}
}

func (s *Selector) failureLocked(nid, vid string, w float64) {
	if s.hold {
		return
	}
	a := s.arm(nid, vid)
	a.B += w
	a.Losses++
	a.FailsRow++
	a.LastFail = now()
	if a.FailsRow >= 3 {
		mult := math.Min(8, math.Pow(2, float64(a.FailsRow-3)))
		a.CoolUntil = now() + s.Policy.Cooldown.Seconds()*mult
	}
}

// Hold: while there is no network (or the computer has just woken up) failures and freezes are not counted.
func (s *Selector) Hold(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hold = on
}

// Fresh: the network is back; pauses for earlier failures are over, every path gets its chance at once.
func (s *Selector) Fresh(nid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.net(nid).Arms {
		a.CoolUntil, a.FailsRow = a.BurstUntil, 0
	}
}

func (s *Selector) Failure(nid, vid string, w float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failureLocked(nid, vid, w)
}

// Freeze records a frozen flow; it reports whether it made a burst (the path is then put aside here).
func (s *Selector) Freeze(nid, vid string, bytes int64, records int, age time.Duration) (burst bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hold {
		return false
	}
	n := s.net(nid)
	var tags []string
	if v := s.variants[vid]; v != nil {
		tags = v.Tags
	}
	t := now()
	n.Freezes = append(n.Freezes, Freeze{T: t, V: vid, Bytes: bytes, Records: records, Age: age.Seconds(), Tags: tags})
	s.failureLocked(nid, vid, 2)
	c := 0
	for _, f := range n.Freezes {
		if f.V == vid && f.T >= t-s.Policy.BurstWindow.Seconds() {
			c++
		}
	}
	if c >= s.Policy.BurstN {
		a := s.arm(nid, vid)
		a.BurstUntil = t + s.Policy.BurstCool.Seconds()
		a.CoolUntil = math.Max(a.CoolUntil, a.BurstUntil)
		return true
	}
	return false
}

// Troubled: flows froze in this network lately (any path).
func (s *Selector) Troubled(nid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.troubledLocked(nid)
}

func (s *Selector) troubledLocked(nid string) bool {
	since := now() - s.Policy.FreezeFlagWindow.Seconds()
	c := 0
	for _, f := range s.net(nid).Freezes {
		if f.T >= since {
			c++
		}
	}
	return c >= s.Policy.FreezeFlagN
}

// Timing: the watchdog's stall time and the wait for the first reply for a new flow in this network (shorter
// where flows freeze; the short first-reply wait only for TLS, whose server answers the ClientHello at once).
func (s *Selector) Timing(nid string, tlsFirst bool) (stall, firstReply time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.Policy
	if !s.troubledLocked(nid) {
		return p.Stall, p.FirstReply
	}
	if tlsFirst {
		return p.StallFast, p.FirstReplyFast
	}
	return p.StallFast, p.FirstReply
}

// SetDirectDown marks every direct path in the network as broken (keeping the first time it was marked) until a
// check at recheck.
func (s *Selector) SetDirectDown(nid string, recheck time.Time, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.net(nid)
	if n.DirectDown == 0 {
		n.DirectDown = now()
	}
	n.DirectRecheck = float64(recheck.UnixNano()) / 1e9
	n.DirectWhy = why
}

func (s *Selector) ClearDirectDown(nid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.net(nid)
	n.DirectDown, n.DirectRecheck, n.DirectWhy = 0, 0, ""
	n.DirectOK = now()
}

// SetDirectFast: the direct paths were compared with the way via Russia here.
func (s *Selector) SetDirectFast(nid string, fast bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.net(nid)
	n.DirectRated, n.DirectFast = now(), fast
}

// DirectFast: direct paths work here and go first; rated: their speed has been compared here.
func (s *Selector) DirectFast(nid string) (fast, rated bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.net(nid)
	return s.Policy.AllowDirect && n.DirectFast && n.DirectDown == 0 && n.DirectOK != 0, n.DirectRated != 0
}

// SetBoost: the variant tagged "boost" may be used (and goes first) or not.
func (s *Selector) SetBoost(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.boost = on; on {
		for _, id := range s.order { // what went wrong with an earlier connection says nothing about this one
			if s.variants[id].Has("boost") {
				for _, n := range s.nets {
					delete(n.Arms, id)
				}
			}
		}
	}
}

// Cooling: the variant has failed several times in a row here.
func (s *Selector) Cooling(nid, vid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.arm(nid, vid).CoolUntil > now()
}

// Leads: the variant goes first and the others give it a moment (the fast way straight to Italy).
func (s *Selector) Leads(nid, vid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.variants[vid]
	return v != nil && s.leadsLocked(nid, v)
}

func (s *Selector) leadsLocked(nid string, v *Variant) bool {
	return v.Has("boost") && s.boost || v.Has("direct-foreign") && s.net(nid).DirectFast
}

// DirectChecked: direct paths were found working in the network, or are marked broken there.
func (s *Selector) DirectChecked(nid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.net(nid)
	return n.DirectDown != 0 || n.DirectOK != 0
}

// DirectDown: whether direct paths are marked broken in the network, since when, and when to check again.
func (s *Selector) DirectDown(nid string) (down bool, since, recheck time.Time, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.net(nid)
	if n.DirectDown == 0 {
		return false, time.Time{}, time.Time{}, ""
	}
	return true, unix(n.DirectDown), unix(n.DirectRecheck), n.DirectWhy
}

func unix(f float64) time.Time { return time.Unix(0, int64(f*1e9)) }

func (s *Selector) thresholdLocked(nid string) bool {
	since := now() - s.Policy.FreezeFlagWindow.Seconds()
	c := 0
	for _, f := range s.net(nid).Freezes {
		if f.T >= since {
			for _, t := range f.Tags {
				if t == "direct-foreign" {
					c++
					break
				}
			}
		}
	}
	return c >= s.Policy.FreezeFlagN
}

func (s *Selector) frozeRecentlyLocked(nid, vid string) bool {
	since := now() - s.Policy.FreezeFlagWindow.Seconds()
	c := 0
	for _, f := range s.net(nid).Freezes {
		if f.V == vid && f.T >= since {
			c++
		}
	}
	return c >= 2
}

// ---- ranking

func (s *Selector) allowed(v *Variant) bool {
	if v.Has("boost") && !s.boost {
		return false
	}
	return v.Port != 0 && (!(v.Has("direct-foreign") || v.Has("boost")) || s.Policy.AllowDirect)
}

func (s *Selector) tiersLocked(nid string, exclude map[string]bool) [3][]string {
	type sc struct {
		s  float64
		id string
	}
	var t [3][]sc
	flagged := s.thresholdLocked(nid)
	nn := s.net(nid)
	directDown := nn.DirectDown != 0 || nn.DirectOK == 0 // broken, or not checked here yet
	tn := now()
	for _, id := range s.order {
		v := s.variants[id]
		if exclude[id] || !s.allowed(v) {
			continue
		}
		a := s.arm(nid, id)
		x := betaSample(math.Max(a.A, 0.05), math.Max(a.B, 0.05))
		lat := a.Lat
		if lat == 0 {
			lat = 0.6
		}
		x *= 1 / (1 + lat/0.5)
		tier := 0
		switch {
		case a.CoolUntil > tn, directDown && v.Has("direct-foreign"):
			tier = 2
		case (flagged && v.Has("direct-foreign")) || s.frozeRecentlyLocked(nid, id):
			tier = 1
			x *= s.Policy.FreezePenalty
		case v.Has("reserve"): // only when the usual paths fail
			tier = 1
			if v.Second {
				x += 1 // before the other reserves and the paths that freeze
			}
		case s.leadsLocked(nid, v):
			x += 1
		}
		t[tier] = append(t[tier], sc{x, id})
	}
	var out [3][]string
	for i := range t {
		sort.Slice(t[i], func(a, b int) bool { return t[i][a].s > t[i][b].s })
		for _, e := range t[i] {
			out[i] = append(out[i], e.id)
		}
	}
	return out
}

// Wave returns racers for the next wave: top-k of the best non-empty tier.
func (s *Selector) Wave(nid string, k int, exclude map[string]bool) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tiersLocked(nid, exclude) {
		if len(t) > 0 {
			if len(t) > k {
				t = t[:k]
			}
			return t
		}
	}
	return nil
}

// Second: the first reserve, if it may be tried now; the race takes it along after its first wave.
func (s *Selector) Second(nid string, tried map[string]bool) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range s.order {
		v := s.variants[id]
		if v.Second && !tried[id] && s.allowed(v) && s.arm(nid, id).CoolUntil <= now() && !s.frozeRecentlyLocked(nid, id) {
			return id
		}
	}
	return ""
}

func (s *Selector) Exhausted(nid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	tn := now()
	any := false
	for _, id := range s.order {
		if !s.allowed(s.variants[id]) || s.variants[id].Via {
			continue
		}
		any = true
		if s.arm(nid, id).CoolUntil <= tn {
			return false
		}
	}
	return any
}

// The second path is checked rarely: every check is a login to the "storage" that the operator can see.
const (
	SecondEvery = time.Hour
	SecondForce = 10 * time.Minute // at the start and in a new network, but not again and again when networks alternate
)

// secondDueLocked also notes the check.
func (s *Selector) secondDueLocked(nid, id string, force bool) bool {
	every, t, k := SecondEvery, now(), nid+" "+id
	if force {
		every = SecondForce
	}
	if t-math.Max(s.checked[k], s.arm(nid, id).LastOK) < every.Seconds() {
		return false
	}
	s.checked[k] = t
	return true
}

// ProbeRare: a path that keeps failing while others work is checked more and more rarely, down to this.
const ProbeRare = 15 * time.Minute

func (s *Selector) probePause(failsRow int) float64 {
	return math.Min(ProbeRare.Seconds(), s.Policy.ProbeEvery.Seconds()*math.Pow(2, float64(min(failsRow, 20)-3)))
}

// NeedsProbe lists allowed variants without a success within the probe interval (all if force).
func (s *Selector) NeedsProbe(nid string, force bool) []*Variant {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Variant
	tn := now()
	works := false // something works here: no hurry with the paths that do not
	for _, id := range s.order {
		works = works || tn-s.arm(nid, id).LastOK <= 2*s.Policy.ProbeEvery.Seconds()
	}
	for _, id := range s.order {
		v := s.variants[id]
		if s.allowed(v) && v.Second {
			if s.secondDueLocked(nid, id, force) {
				out = append(out, v)
			}
			continue
		}
		if !s.allowed(v) || v.Via { // checked by their own means; a probe would start a call
			continue
		}
		a := s.arm(nid, id)
		if !force && works && a.FailsRow >= 3 && tn-a.LastFail < s.probePause(a.FailsRow) {
			continue
		}
		if force || tn-a.LastOK > s.Policy.ProbeEvery.Seconds() {
			out = append(out, v)
		}
	}
	return out
}

type Row struct {
	ID      string  `json:"id"`
	POK     float64 `json:"p_ok"`
	LatMS   int     `json:"lat_ms"`
	Wins    int     `json:"wins"`
	Losses  int     `json:"losses"`
	Cooling bool    `json:"cooling"`
	Tier    int     `json:"tier"`
	Core    string  `json:"core"`
	Allowed bool    `json:"allowed"`
	OKAgeS  int     `json:"ok_age_s"` // seconds since the last success, -1 if never
}

type Snapshot struct {
	Network    string   `json:"network"`
	Label      string   `json:"label"`
	Threshold  bool     `json:"threshold_network"`
	DirectDown bool     `json:"direct_down"`
	Freezes    []Freeze `json:"freezes"`
	Variants   []Row    `json:"variants"`
}

func (s *Selector) Snapshot(nid string) Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.net(nid)
	tiers := s.tiersLocked(nid, nil)
	tierOf := map[string]int{}
	for i, t := range tiers {
		for _, id := range t {
			tierOf[id] = i
		}
	}
	var rows []Row
	for _, id := range s.order {
		a := s.arm(nid, id)
		v := s.variants[id]
		tr, ok := tierOf[id]
		if !ok {
			tr = -1
		}
		age := -1
		if a.LastOK > 0 {
			age = int(now() - a.LastOK)
		}
		rows = append(rows, Row{ID: id, POK: math.Round(a.A/(a.A+a.B)*1000) / 1000, LatMS: int(a.Lat * 1000),
			Wins: a.Wins, Losses: a.Losses, Cooling: a.CoolUntil > now(), Tier: tr, Core: v.Core, Allowed: s.allowed(v),
			OKAgeS: age})
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].POK > rows[j].POK })
	fr := n.Freezes
	if len(fr) > 20 {
		fr = fr[len(fr)-20:]
	}
	fr = append([]Freeze{}, fr...) // never null in JSON
	if rows == nil {
		rows = []Row{}
	}
	return Snapshot{Network: nid, Label: n.Label, Threshold: s.thresholdLocked(nid), DirectDown: n.DirectDown != 0, Freezes: fr, Variants: rows}
}

// ---- Beta sampling via two Gamma draws (Marsaglia-Tsang).

func gammaSample(k float64) float64 {
	if k < 1 {
		return gammaSample(k+1) * math.Pow(rand.Float64(), 1/k)
	}
	d := k - 1.0/3
	c := 1 / math.Sqrt(9*d)
	for {
		x := rand.NormFloat64()
		v := 1 + c*x
		if v <= 0 {
			continue
		}
		v = v * v * v
		u := rand.Float64()
		if u < 1-0.0331*x*x*x*x || math.Log(u) < 0.5*x*x+d*(1-v+math.Log(v)) {
			return d * v
		}
	}
}

func betaSample(a, b float64) float64 {
	x := gammaSample(a)
	y := gammaSample(b)
	return x / (x + y)
}
