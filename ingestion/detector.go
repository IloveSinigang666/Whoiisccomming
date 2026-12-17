package main

import (
	"fmt"
	"log"
	"math"
	"strings"
	"sync"
	"time"
)

// Threat is the canonical alert shape consumed by the API and dashboard.
// Src is the REMOTE endpoint this threat is keyed on. For inbound attacks it
// is the attacker; for outbound detections (Dir == "out", e.g. Data Exfil) it
// is the DESTINATION your host sent data to — the actor there is your own
// machine, which the API adds as `host` when the WAN IP is known.
type Threat struct {
	ID         string  `json:"id"`
	Kind       string  `json:"kind"`
	Desc       string  `json:"desc"`
	Severity   string  `json:"severity"` // critical | high | medium | low
	Src        string  `json:"src"`
	SrcCountry string  `json:"srcCountry"`
	Dir        string  `json:"dir,omitempty"` // "out" = traffic YOUR host sent (Src = destination)
	TS         float64 `json:"ts"`
}

// ---- detection knobs ----

type detectConfig struct {
	WindowDur    time.Duration // sliding evaluation window
	ScanPorts    int           // distinct dst ports from one src => port scan
	ConnFlood    int           // distinct src ports to one dst port => conn flood
	VolumeAttack int64         // bytes/window => DDoS burst
	VolumeSusp   int64         // bytes/window => volume spike
	Cooldown     time.Duration // same kind+src suppression
}

func detectCfgFromEnv() detectConfig {
	return detectConfig{
		WindowDur:    time.Duration(envInt("DETECT_WINDOW_S", 10)) * time.Second,
		ScanPorts:    envInt("SCAN_PORTS", 15),
		ConnFlood:    envInt("CONN_FLOOD", 20),
		VolumeAttack: int64(envInt("VOL_ATTACK_KB", 4096)) * 1024, // 4MB / window
		VolumeSusp:   int64(envInt("VOL_SUSP_KB", 1024)) * 1024,   // 1MB / window
		Cooldown:     time.Duration(envInt("DETECT_COOLDOWN_S", 30)) * time.Second,
	}
}

// ---- per-src profile ----

// srcProfile aggregates one remote's behaviour over the detection window,
// split by direction — inbound volume is a potential DDoS, outbound volume
// from YOUR host is potential data exfiltration (never "block the server").
type srcProfile struct {
	windowStart time.Time
	inBytes     int64
	outBytes    int64
	inPkts      int64 // real packet count (collectors export pkts now)
	country     string
	dstPorts    map[uint16]struct{}
	// localPort -> set of "remoteIP:remotePort" tuples FIRST SEEN this window.
	// Many NEW inbound connections toward one local port = a connection flood
	// on that port. TCP-only: UDP "connections" are replies carrying our own
	// ephemeral ports (the DNS false-positive).
	conns map[uint16]map[string]struct{}
}

func newSrcProfile(now time.Time, country string) *srcProfile {
	return &srcProfile{
		windowStart: now,
		country:     country,
		dstPorts:    make(map[uint16]struct{}),
		conns:       make(map[uint16]map[string]struct{}),
	}
}

// ---- detector ----

type detector struct {
	cfg     detectConfig
	out     chan<- Threat
	nowFn   func() time.Time
	newIDFn func() string
	idGen   int64

	mu        sync.Mutex
	srcs      map[string]*srcProfile
	cooldowns map[string]time.Time // "kind|src" -> last emit

	// R4 beaconing: per (remote, port) inbound timestamp memory (last 40)
	beacons  map[beaconKey][]float64
	observed int64

	// global inbound flood adjudication (P2) — nil until enableFlood
	fw *floodWatch
}

// enableFlood attaches the global flood watch. Called from main; tests call
// it explicitly, so a bare newDetector() keeps the legacy behaviour.
func (d *detector) enableFlood(fc floodConfig, base baselineStore) {
	d.fw = newFloodWatch(fc, base)
}

// setBaseline attaches the hour-of-day EWMA store after construction (the
// writer, which owns the redis client, is created later in main).
func (d *detector) setBaseline(base baselineStore) {
	if d.fw != nil {
		d.fw.base = base
	}
}

type beaconKey struct {
	src  string
	port int
}

func newDetector(cfg detectConfig, out chan<- Threat) *detector {
	return &detector{
		cfg:       cfg,
		out:       out,
		nowFn:     time.Now,
		newIDFn:   newID,
		srcs:      make(map[string]*srcProfile),
		cooldowns: make(map[string]time.Time),
		beacons:   make(map[beaconKey][]float64),
	}
}

// Observe feeds one flow into the detection window. Every observation first
// sweeps and evaluates all profiles whose window has closed — this is what
// makes window rollover independent of which source happens to speak next.
func (d *detector) Observe(f Flow) {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := d.nowFn()

	// global inbound flood adjudication — window rollover produces verdicts
	if d.fw != nil {
		for _, th := range d.fw.observe(f, now) {
			d.emit(th)
		}
	}

	// flush every profile whose window has closed (delete-during-range is safe)
	for src, p := range d.srcs {
		if now.Sub(p.windowStart) >= d.cfg.WindowDur {
			d.evaluate(src, p, now)
		}
	}

	p, ok := d.srcs[f.Src]
	if !ok {
		p = newSrcProfile(now, f.SrcCountry)
		d.srcs[f.Src] = p
	}

	if f.Dir == "out" {
		// YOUR host -> remote: candidate exfiltration, not an attack by remote
		p.outBytes += f.Vol
		return
	}
	// inbound: remote -> your host — feed the attack heuristics
	p.inBytes += f.Vol
	p.inPkts += f.Pkts
	p.dstPorts[uint16(f.Port)] = struct{}{}
	// connection flood tracking: NEW inbound TCP connections toward a local
	// port. For dir=in, f.SrcPort is the LOCAL port being contacted; the
	// (remoteIP:remotePort) tuple is what counts as a distinct connection.
	if f.Proto == "tcp" && f.SrcPort > 0 && f.Port > 0 {
		set, exists := p.conns[uint16(f.SrcPort)]
		if !exists {
			set = make(map[string]struct{})
			p.conns[uint16(f.SrcPort)] = set
		}
		if len(set) < 5000 {
			set[f.Src+":"+strconvItoa(f.Port)] = struct{}{}
		}
	}

	// R4 beaconing: inbound connections at suspiciously regular intervals
	// (malware C2 callbacks phone home on timers). Real sources only.
	if f.Source != "sim" && f.Port > 0 {
		d.observed++
		bk := beaconKey{f.Src, f.Port}
		series := append(d.beacons[bk], f.TS)
		if len(series) > 40 {
			series = series[len(series)-40:]
		}
		d.beacons[bk] = series
		d.checkBeacon(bk, series, p.country)

		if d.observed%500 == 0 { // prune stale series
			cutoff := float64(now.Add(-30 * time.Minute).Unix())
			for k2, s2 := range d.beacons {
				if len(s2) > 0 && s2[len(s2)-1] < cutoff {
					delete(d.beacons, k2)
				}
			}
		}
	}
}

// evaluate checks one src's closed window and emits threats (cooldown-gated).
func (d *detector) evaluate(src string, p *srcProfile, now time.Time) {
	winSec := int64(d.cfg.WindowDur.Seconds())
	if winSec < 1 {
		winSec = 1
	}

	// 1) port scan: many distinct dst ports
	if len(p.dstPorts) >= d.cfg.ScanPorts {
		sev := "high"
		if len(p.dstPorts) >= d.cfg.ScanPorts*3 {
			sev = "critical"
		}
		d.emit(Threat{
			Kind: "Port Scan", Severity: sev,
			Desc: fmt.Sprintf("%d distinct ports probed in %ds", len(p.dstPorts), winSec),
			Src:  src, SrcCountry: p.country, TS: float64(now.UnixMilli()) / 1000,
		})
	}

	// 2) connection flood — NEW inbound TCP connections toward a local port.
	//    TCP-only by construction (UDP replies are not connections); multiple
	//    distinct remote tuples toward one local port = flood on that port.
	for localPort, remotes := range p.conns {
		if len(remotes) >= d.cfg.ConnFlood {
			sev := "high"
			if len(remotes) >= d.cfg.ConnFlood*3 {
				sev = "critical"
			}
			srcIPs := make(map[string]struct{}, len(remotes))
			for tuple := range remotes {
				if i := strings.LastIndexByte(tuple, ':'); i > 0 {
					srcIPs[tuple[:i]] = struct{}{}
				}
			}
			d.emit(Threat{
				Kind: "Connection Flood", Severity: sev,
				Desc: fmt.Sprintf("%d new connections to local port %d in %ds from %d sources", len(remotes), localPort, winSec, len(srcIPs)),
				Src:  src, SrcCountry: p.country, TS: float64(now.UnixMilli()) / 1000,
			})
			break // one report per window per src is enough
		}
	}

	// 3) volumetric — INBOUND from this single source. This lane is "probably
	//    one big transfer": the DDoS label belongs to the global flood
	//    adjudicator (flood.go), which needs PPS + source count + packet size.
	pktPart := ""
	if p.inPkts > 0 {
		pktPart = fmt.Sprintf(" (%.0f pkt, avg %d B/pkt)", float64(p.inPkts), p.inBytes/p.inPkts)
	}
	switch {
	case p.inBytes >= d.cfg.VolumeAttack:
		d.emit(Threat{
			Kind: "Inbound Volume Spike", Severity: "critical",
			Desc: fmt.Sprintf("%.1f MB inbound from this source in %ds%s", float64(p.inBytes)/(1024*1024), winSec, pktPart),
			Src:  src, SrcCountry: p.country, TS: float64(now.UnixMilli()) / 1000,
		})
	case p.inBytes >= d.cfg.VolumeSusp:
		d.emit(Threat{
			Kind: "Volume Spike", Severity: "medium",
			Desc: fmt.Sprintf("%.1f MB inbound from this source in %ds", float64(p.inBytes)/(1024*1024), winSec),
			Src:  src, SrcCountry: p.country, TS: float64(now.UnixMilli()) / 1000,
		})
	}

	// 4) volumetric — OUTBOUND from YOUR host = potential data exfiltration.
	//    The remote is the destination, not an attacker: blocking it would cut
	//    your own connection. Alert-only by design; Dir marks the direction so
	//    the UI can show "YOUR host -> destination" instead of implying the
	//    destination is the source.
	switch {
	case p.outBytes >= d.cfg.VolumeAttack:
		d.emit(Threat{
			Kind: "Data Exfil", Severity: "critical",
			Desc: fmt.Sprintf("YOUR host sent %.1f MB to this destination in %ds — unusual outbound volume", float64(p.outBytes)/(1024*1024), winSec),
			Src:  src, SrcCountry: p.country, Dir: "out", TS: float64(now.UnixMilli()) / 1000,
		})
	case p.outBytes >= d.cfg.VolumeSusp:
		d.emit(Threat{
			Kind: "Data Exfil", Severity: "medium",
			Desc: fmt.Sprintf("YOUR host sent %.1f MB to this destination in %ds — review if expected", float64(p.outBytes)/(1024*1024), winSec),
			Src:  src, SrcCountry: p.country, Dir: "out", TS: float64(now.UnixMilli()) / 1000,
		})
	}

	// window flushed — drop the profile
	delete(d.srcs, src)
}

// checkBeacon: >= 6 inbound connections to the same (src,port) whose gaps
// have low variance = a beacon. Covers 5s..30min periods, coefficient of
// variation <= 0.2.
func (d *detector) checkBeacon(bk beaconKey, series []float64, country string) {
	n := len(series)
	if n < 6 {
		return
	}
	use := series
	if n > 12 {
		use = series[n-12:]
	}
	if len(use) < 6 {
		return
	}
	var gaps []float64
	for i := 1; i < len(use); i++ {
		gaps = append(gaps, use[i]-use[i-1])
	}
	var sum float64
	for _, g := range gaps {
		sum += g
	}
	mean := sum / float64(len(gaps))
	if mean < 5 || mean > 1800 {
		return // too fast (own traffic echoes) or too slow to care
	}
	var sq float64
	for _, g := range gaps {
		dv := g - mean
		sq += dv * dv
	}
	sd := math.Sqrt(sq / float64(len(gaps)))
	if mean <= 0 || sd/mean > 0.2 {
		return // irregular — not a beacon
	}
	d.emit(Threat{
		Kind: "Beaconing", Severity: "high",
		Desc: fmt.Sprintf("regular callbacks every %.1fs (+-%.1fs) - %d beacons to port %d (possible C2)", mean, sd, n, bk.port),
		Src:  bk.src, SrcCountry: country, TS: float64(d.nowFn().UnixMilli()) / 1000,
	})
}

// emit respects the per kind+src cooldown. Flood verdicts use their own
// (longer) cooldown — an ongoing DDoS re-alerts once a minute, not per window.
// Distributed floods are keyed GLOBALLY: the attributed "top source" changes
// between windows while contributors are near-equal, and the event is the
// network-wide condition, not any single host.
func (d *detector) emit(t Threat) {
	cd := d.cfg.Cooldown
	key := t.Kind + "|" + t.Src
	if d.fw != nil && strings.HasPrefix(t.Kind, "DDoS Flood") {
		cd = d.fw.cfg.Cooldown
		if t.Kind == "DDoS Flood (distributed)" {
			key = t.Kind
		}
	}
	if last, seen := d.cooldowns[key]; seen && d.nowFn().Sub(last) < cd {
		return
	}
	d.cooldowns[key] = d.nowFn()
	t.ID = d.newIDFn()
	log.Printf("[detect] %s: %s from %s (%s) — %s", t.Severity, t.Kind, t.Src, t.SrcCountry, t.Desc)

	select {
	case d.out <- t:
	default:
		// detector channel full: drop rather than block the hot path
	}
}
