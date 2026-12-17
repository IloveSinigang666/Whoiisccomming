package main

// Global inbound flood detection — the real-DDoS lane.
//
// The per-source engine in detector.go can only see ONE remote at a time: a
// distributed flood (many sources, small packets) evades every per-source
// threshold, while a single big download trips the volume check. This window
// aggregator looks at ALL inbound traffic together and adjudicates with the
// canonical flood signals:
//
//	bandwidth (Mbps) · packets/sec · avg packet size ·
//	distinct source count · top-source share · top local port concentration ·
//	deviation from the hour-of-day baseline
//
// A flood is many small packets from many hosts toward one port; a download
// is few large packets from one host. The verdict text carries the raw
// measurements, never a synthesized one (same honesty rules as everything
// else in this stack).
//
// Inbound only (dir=in): this host's perspective. Outbound belongs to the
// Data Exfil lane. Feed flow: detector.Observe → floodWatch.observe; window
// close is lazy like the per-source engine (evaluated on the next flow after
// WindowDur elapses).

import (
	"fmt"
	"sync"
	"time"
)

type floodConfig struct {
	PPSMin    int64         // minimum packets/sec for any flood verdict
	SrcMin    int           // minimum distinct sources for a distributed verdict
	PktAvgMax int64         // max avg packet size (bytes) — floods are small packets
	ShareMax  float64       // max top-source share for distributed verdicts
	MinKBps   int64         // bandwidth floor (kbit/s) below which nothing fires
	WindowDur time.Duration // same windows as the per-source engine
	Cooldown  time.Duration // repeat suppression per verdict kind
}

func floodCfgFromEnv() floodConfig {
	return floodConfig{
		PPSMin:    int64(envInt("FLOOD_PPS", 2000)),
		SrcMin:    envInt("FLOOD_SRC_MIN", 40),
		PktAvgMax: int64(envInt("FLOOD_PKT_MAX", 700)),
		ShareMax:  envFloat("FLOOD_SHARE", 0.5),
		MinKBps:   int64(envInt("FLOOD_MIN_KBPS", 2000)), // 2 Mbps floor
		WindowDur: time.Duration(envInt("DETECT_WINDOW_S", 10)) * time.Second,
		Cooldown:  time.Duration(envInt("FLOOD_COOLDOWN_S", 60)) * time.Second,
	}
}

// baselineStore is the hour-of-day EWMA store (Redis in production). Update
// folds the current value in and returns the deviation factor; 0 = suppressed
// (cold start or no store).
type baselineStore interface {
	Update(hourOfDay int, curKbps float64) float64
}

const (
	floodSrcCap  = 10_000 // distinct sources tracked per window
	floodPortCap = 4_096  // distinct local ports tracked per window
)

type srcVol struct {
	bytes   int64
	pkts    int64
	country string
}

type portVol struct {
	bytes int64
	pkts  int64
	srcs  map[string]struct{}
}

type floodWatch struct {
	cfg  floodConfig
	base baselineStore // may be nil (no baseline evidence)

	mu          sync.Mutex
	windowStart time.Time
	totalBytes  int64
	totalPkts   int64
	perSource   map[string]*srcVol
	perPort     map[uint16]*portVol
	overflow    bool // more distinct sources than floodSrcCap
}

func newFloodWatch(cfg floodConfig, base baselineStore) *floodWatch {
	return &floodWatch{
		cfg:       cfg,
		base:      base,
		perSource: make(map[string]*srcVol),
		perPort:   make(map[uint16]*portVol),
	}
}

// observe accumulates one inbound flow and returns any verdicts produced by a
// window rollover. Simulated flows and outbound flows are ignored.
func (fw *floodWatch) observe(f Flow, now time.Time) []Threat {
	if f.Source == "sim" || f.Dir == "out" {
		return nil
	}
	fw.mu.Lock()
	defer fw.mu.Unlock()

	var out []Threat
	if now.Sub(fw.windowStart) >= fw.cfg.WindowDur {
		out = fw.evaluateLocked(now)
		fw.resetLocked(now)
	}

	fw.totalBytes += f.Vol
	fw.totalPkts += f.Pkts

	if s, ok := fw.perSource[f.Src]; ok {
		s.bytes += f.Vol
		s.pkts += f.Pkts
		if f.SrcCountry != "" && f.SrcCountry != "XX" {
			s.country = f.SrcCountry
		}
	} else if len(fw.perSource) < floodSrcCap {
		fw.perSource[f.Src] = &srcVol{bytes: f.Vol, pkts: f.Pkts, country: f.SrcCountry}
	} else {
		fw.overflow = true
	}

	if f.SrcPort > 0 {
		if p, ok := fw.perPort[uint16(f.SrcPort)]; ok {
			p.bytes += f.Vol
			p.pkts += f.Pkts
			if len(p.srcs) < 1000 {
				p.srcs[f.Src] = struct{}{}
			}
		} else if len(fw.perPort) < floodPortCap {
			fw.perPort[uint16(f.SrcPort)] = &portVol{
				bytes: f.Vol, pkts: f.Pkts,
				srcs: map[string]struct{}{f.Src: {}},
			}
		}
	}
	return out
}

func (fw *floodWatch) resetLocked(now time.Time) {
	fw.windowStart = now
	fw.totalBytes, fw.totalPkts = 0, 0
	fw.perSource = make(map[string]*srcVol)
	fw.perPort = make(map[uint16]*portVol)
	fw.overflow = false
}

// evaluateLocked adjudicates one closed window. Returns 0..2 threats.
func (fw *floodWatch) evaluateLocked(now time.Time) []Threat {
	if fw.totalBytes == 0 || fw.totalPkts == 0 {
		return nil
	}
	winSec := fw.cfg.WindowDur.Seconds()
	if winSec < 1 {
		winSec = 1
	}
	kbps := float64(fw.totalBytes) * 8 / winSec / 1000
	if int64(kbps) < fw.cfg.MinKBps {
		// below the floor: still teach the baseline, but never alert
		if fw.base != nil {
			fw.base.Update(now.Hour(), kbps)
		}
		return nil
	}

	pps := float64(fw.totalPkts) / winSec
	avgPkt := fw.totalBytes / fw.totalPkts

	var topSrc string
	var topSrcBytes int64
	var topCountry string
	for ip, s := range fw.perSource {
		if s.bytes > topSrcBytes {
			topSrc, topSrcBytes, topCountry = ip, s.bytes, s.country
		}
	}
	topShare := float64(topSrcBytes) / float64(fw.totalBytes)

	var topPort uint16
	var topPortBytes int64
	var topPortSrcs int
	for port, p := range fw.perPort {
		if p.bytes > topPortBytes {
			topPort, topPortBytes, topPortSrcs = port, p.bytes, len(p.srcs)
		}
	}
	portShare := float64(topPortBytes) / float64(fw.totalBytes)

	srcCount := len(fw.perSource)
	srcLabel := fmt.Sprintf("%d", srcCount)
	if fw.overflow {
		srcLabel = fmt.Sprintf("%d+", srcCount)
	}

	baseNote := ""
	if fw.base != nil {
		if factor := fw.base.Update(now.Hour(), kbps); factor >= 3 {
			baseNote = fmt.Sprintf(" · ×%.1f normal for this hour", factor)
		}
	}

	evidence := fmt.Sprintf("%.0f pps · %.1f Mbps · %s sources · avg %d B · top port %d (%.0f%%, %d srcs)%s",
		pps, kbps/1000, srcLabel, avgPkt, topPort, portShare*100, topPortSrcs, baseNote)
	ts := float64(now.UnixMilli()) / 1000

	// The small-packet filter separates floods from downloads: a 100 Mbps
	// download is ~8k pps of ~1500 B packets, a flood is high pps of small
	// packets. Big-packet single-source volume stays in the per-source
	// "Inbound Volume Spike" lane instead.
	smallPkts := avgPkt <= fw.cfg.PktAvgMax
	if smallPkts && pps >= float64(fw.cfg.PPSMin) {
		if srcCount >= fw.cfg.SrcMin && topShare <= fw.cfg.ShareMax {
			return []Threat{{
				Kind: "DDoS Flood (distributed)", Severity: "critical",
				Desc: "flood adjudication: many small-packet sources toward this host — " + evidence,
				Src:  topSrc, SrcCountry: topCountry, TS: ts,
			}}
		}
		// one source dominates (or too few sources for "distributed") but the
		// packet profile is still a flood — attribute it to the top source
		if topShare > fw.cfg.ShareMax {
			return []Threat{{
				Kind: "DDoS Flood (single source)", Severity: "high",
				Desc: "flood adjudication: single-source packet flood toward this host — " + evidence,
				Src:  topSrc, SrcCountry: topCountry, TS: ts,
			}}
		}
	}
	return nil
}
