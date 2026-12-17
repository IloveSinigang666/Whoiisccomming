package main

import (
	"strings"
	"testing"
	"time"
)

// fakeBaseline returns a fixed factor and counts calls — keeps flood verdict
// tests independent of redis.
type fakeBaseline struct {
	factor float64
	calls  int
}

func (f *fakeBaseline) Update(hourOfDay int, curKbps float64) float64 {
	f.calls++
	return f.factor
}

func floodFlow(src string, localPort, remotePort int, vol, pkts int64) Flow {
	f := flow(src, remotePort, vol)
	f.SrcPort = localPort
	f.Pkts = pkts
	f.Proto = "tcp"
	return f
}

// runFlood feeds flows across one window and forces rollover with a filler
// observation one window later; verdicts from the closed window are returned.
func runFlood(fw *floodWatch, flows []Flow) []Threat {
	start := time.Unix(1700000000, 0)
	step := fw.cfg.WindowDur / time.Duration(len(flows)+1)
	var got []Threat
	for i, f := range flows {
		got = append(got, fw.observe(f, start.Add(step*time.Duration(i)))...)
	}
	// filler a full window later triggers evaluation of the closed window
	got = append(got, fw.observe(flow("8.8.8.8", 80, 10), start.Add(fw.cfg.WindowDur+time.Second))...)
	return got
}

func kindsOf(threats []Threat) []string {
	var out []string
	for _, t := range threats {
		out = append(out, t.Kind)
	}
	return out
}

// Distributed flood: many small-packet sources (60 × 500 pkt × 150 B =
// 4.5 MB, 30 000 pkt ≈ 3 000 pps) → critical distributed verdict.
func TestFloodDistributed(t *testing.T) {
	cfg := floodCfgFromEnv()
	fw := newFloodWatch(cfg, nil)

	var flows []Flow
	for s := 0; s < 60; s++ {
		src := "45.9." + itoa(s) + ".7"
		for i := 0; i < 10; i++ {
			flows = append(flows, floodFlow(src, 443, 30000+i, 7500, 50))
		}
	}
	got := runFlood(fw, flows)
	if len(got) != 1 {
		t.Fatalf("want 1 verdict, got %v", kindsOf(got))
	}
	th := got[0]
	if th.Kind != "DDoS Flood (distributed)" || th.Severity != "critical" {
		t.Fatalf("wrong verdict: %s %s", th.Kind, th.Severity)
	}
	for _, want := range []string{"pps", "Mbps", "sources", "avg", "top port"} {
		if !strings.Contains(th.Desc, want) {
			t.Errorf("evidence missing %q in %q", want, th.Desc)
		}
	}
}

// Single-source packet flood: 30 000 small packets from ONE source
// (3 MB, 3 000 pps, avg 100 B) → high single-source verdict.
func TestFloodSingleSource(t *testing.T) {
	cfg := floodCfgFromEnv()
	fw := newFloodWatch(cfg, nil)

	var flows []Flow
	for i := 0; i < 30; i++ {
		flows = append(flows, floodFlow("77.88.99.1", 80, 40000+i, 100000, 1000))
	}
	got := runFlood(fw, flows)
	if len(got) != 1 || got[0].Kind != "DDoS Flood (single source)" {
		t.Fatalf("want single-source verdict, got %v", kindsOf(got))
	}
	if got[0].Src != "77.88.99.1" {
		t.Fatalf("verdict must be attributed to the top source, got %s", got[0].Src)
	}
}

// A big download: one source, 20 000 large packets (25 MB, 2 000 pps,
// avg 1 250 B) — high pps but BIG packets: no flood verdict here (the
// per-source volume lane reports it instead).
func TestFloodBigDownloadNotDDoS(t *testing.T) {
	cfg := floodCfgFromEnv()
	fw := newFloodWatch(cfg, nil)

	var flows []Flow
	for i := 0; i < 20; i++ {
		flows = append(flows, floodFlow("44.55.66.77", 40000+i, 443, 1250000, 1000))
	}
	for _, th := range runFlood(fw, flows) {
		if strings.HasPrefix(th.Kind, "DDoS Flood") {
			t.Fatalf("big-packet download wrongly flagged as flood: %s (%s)", th.Kind, th.Desc)
		}
	}
}

// Below the bandwidth floor: same distributed pattern but tiny volume — the
// baseline still learns, but no verdict fires.
func TestFloodBelowFloorSilent(t *testing.T) {
	cfg := floodCfgFromEnv()
	fb := &fakeBaseline{}
	fw := newFloodWatch(cfg, fb)

	var flows []Flow
	for s := 0; s < 60; s++ {
		flows = append(flows, floodFlow("45.9.1."+itoa(s), 443, 30000, 200, 4))
	}
	if got := runFlood(fw, flows); len(got) != 0 {
		t.Fatalf("below-floor flood must stay silent, got %v", kindsOf(got))
	}
	if fb.calls == 0 {
		t.Fatal("baseline must still be updated below the floor")
	}
}

// Few sources with low share — neither distributed (needs SrcMin) nor
// single-source (needs a dominant share): stay silent rather than guess.
func TestFloodFewSourcesSilent(t *testing.T) {
	cfg := floodCfgFromEnv()
	fw := newFloodWatch(cfg, nil)

	var flows []Flow
	for s := 0; s < 8; s++ {
		for i := 0; i < 10; i++ {
			flows = append(flows, floodFlow("45.8.1."+itoa(s), 443, 30000+i, 31250, 250))
		}
	}
	// 8 sources × 2 500 pkt = 20 000 pkt (2 000 pps), 2.5 MB, avg 125 B,
	// share ≈ 12.5% → ambiguous middle: silent.
	for _, th := range runFlood(fw, flows) {
		if strings.HasPrefix(th.Kind, "DDoS Flood") {
			t.Fatalf("ambiguous pattern wrongly adjudicated: %s", th.Desc)
		}
	}
}

// Baseline evidence appears in the verdict text when the store reports a
// significant deviation.
func TestFloodBaselineEvidence(t *testing.T) {
	cfg := floodCfgFromEnv()
	fw := newFloodWatch(cfg, &fakeBaseline{factor: 8.2})

	var flows []Flow
	for s := 0; s < 60; s++ {
		flows = append(flows, floodFlow("45.9.2."+itoa(s), 443, 30000, 75000, 500))
	}
	got := runFlood(fw, flows)
	if len(got) != 1 {
		t.Fatalf("want 1 verdict, got %v", kindsOf(got))
	}
	if !strings.Contains(got[0].Desc, "×8.2 normal for this hour") {
		t.Fatalf("baseline evidence missing: %q", got[0].Desc)
	}
}

// Pure EWMA math: cold start suppression, steady-state factor.
func TestBaselineFold(t *testing.T) {
	// cold start: no factor until baselineMinN observations
	e, n, f := baselineFold(0, 0, 1000)
	if e != 1000 || n != 1 || f != 0 {
		t.Fatalf("cold-start fold wrong: e=%v n=%d f=%v", e, n, f)
	}
	e, n, f = baselineFold(e, n, 1000)
	if n != 2 || f != 0 {
		t.Fatalf("still cold at n=2: f=%v", f)
	}
	e, n, f = baselineFold(e, n, 1000)
	if n != 3 || f != 1 {
		t.Fatalf("stable 1000 with n=3 should factor 1.0: e=%v f=%v", e, f)
	}
	// a spike: 20× the estimate (EWMA absorbs part of it on the first fold)
	_, _, f = baselineFold(e, n, 20000)
	if f < 5 {
		t.Fatalf("spike factor too low: %v", f)
	}
	// noise floor: tiny estimates never ratio
	_, _, f = baselineFold(100, 10, 100)
	if f != 0 {
		t.Fatalf("sub-floor estimate must suppress, got %v", f)
	}
}

// Integration: the detector emits flood verdicts on window rollover and the
// flood cooldown suppresses immediate repeats.
func TestFloodIntegrationWithDetector(t *testing.T) {
	cfg := detectCfgFromEnv()
	fc := floodCfgFromEnv()
	d, out, clk := newTestDetector(t, cfg)
	d.enableFlood(fc, nil)

	// one window of distributed flood, then rollover
	for s := 0; s < 60; s++ {
		for i := 0; i < 10; i++ {
			f := floodFlow("45.7.1."+itoa(s), 443, 30000, 7500, 50)
			f.TS = 1700000000
			d.Observe(f)
		}
	}
	rollover(clk, d, 11)

	found := false
	for _, th := range drain(t, out) {
		if th.Kind == "DDoS Flood (distributed)" {
			found = true
		}
	}
	if !found {
		t.Fatal("flood verdict not emitted through detector.Observe")
	}

	// second identical window immediately after — flood cooldown (60s) holds
	for s := 0; s < 60; s++ {
		for i := 0; i < 10; i++ {
			f := floodFlow("45.7.1."+itoa(s), 443, 30000, 7500, 50)
			f.TS = 1700000015
			d.Observe(f)
		}
	}
	rollover(clk, d, 10)
	for _, th := range drain(t, out) {
		if th.Kind == "DDoS Flood (distributed)" {
			t.Fatal("flood cooldown failed to suppress the repeat")
		}
	}
}
