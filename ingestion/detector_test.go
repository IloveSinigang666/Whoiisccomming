package main

import (
	"fmt"
	"testing"
	"time"
)

// testClock lets each test move time forward without locks (tests are
// single-goroutine; Observe must never be called while holding d.mu).
type testClock struct{ t time.Time }

func newTestDetector(t *testing.T, cfg detectConfig) (*detector, chan Threat, *testClock) {
	t.Helper()
	out := make(chan Threat, 64)
	d := newDetector(cfg, out)
	clk := &testClock{t: time.Unix(1700000000, 0)}
	d.nowFn = func() time.Time { return clk.t }
	d.newIDFn = func() string {
		d.idGen++
		return fmt.Sprintf("t%d", d.idGen)
	}
	return d, out, clk
}

func flow(src string, port int, vol int64) Flow {
	return Flow{
		ID: "x", Src: src, SrcCountry: "CN", Port: port, Vol: vol,
		Type: "normal", TS: 1700000000,
	}
}

func drain(t *testing.T, ch chan Threat) []Threat {
	t.Helper()
	var got []Threat
	for {
		select {
		case th := <-ch:
			got = append(got, th)
		default:
			return got
		}
	}
}

// rollover advances the clock past the window and observes a filler flow from
// a neutral source, which forces evaluation of all open profiles.
func rollover(clk *testClock, d *detector, seconds int64) {
	clk.t = clk.t.Add(time.Duration(seconds) * time.Second)
	d.Observe(flow("8.8.8.8", 80, 100))
}

func TestPortScanDetected(t *testing.T) {
	d, out, clk := newTestDetector(t, detectCfgFromEnv())

	// 15 distinct dst ports from one src -> port scan (threshold 15)
	for port := 20; port < 35; port++ {
		d.Observe(flow("9.9.9.9", port, 100))
	}
	rollover(clk, d, 11)

	found := false
	for _, th := range drain(t, out) {
		if th.Kind == "Port Scan" && th.Src == "9.9.9.9" {
			found = true
			if th.Severity != "high" {
				t.Errorf("expected high severity, got %s", th.Severity)
			}
		}
	}
	if !found {
		t.Fatal("port scan not detected")
	}
}

func TestPortScanCriticalAtScale(t *testing.T) {
	d, out, clk := newTestDetector(t, detectCfgFromEnv())

	for port := 20; port < 70; port++ { // 50 ports >= 15*3 -> critical
		d.Observe(flow("7.7.7.7", port, 100))
	}
	rollover(clk, d, 11)

	found := false
	for _, th := range drain(t, out) {
		if th.Kind == "Port Scan" && th.Src == "7.7.7.7" {
			found = true
			if th.Severity != "critical" {
				t.Errorf("expected critical, got %s", th.Severity)
			}
		}
	}
	if !found {
		t.Fatal("scaled port scan not detected")
	}
}

func TestConnectionFloodDetected(t *testing.T) {
	d, out, clk := newTestDetector(t, detectCfgFromEnv())

	// 20 NEW inbound TCP connections toward local port 22 (many remote
	// tuples: the flood is on OUR service port) -> Connection Flood
	for rp := 40000; rp < 40020; rp++ {
		f := flow("6.6.6.6", rp, 100)
		f.SrcPort = 22 // local port (the service being hit)
		f.Proto = "tcp"
		d.Observe(f)
	}
	rollover(clk, d, 11)

	found := false
	for _, th := range drain(t, out) {
		if th.Kind == "Connection Flood" && th.Src == "6.6.6.6" {
			found = true
		}
	}
	if !found {
		t.Fatal("connection flood not detected")
	}
}

// UDP reply traffic (DNS pattern): many distinct local ephemeral ports, same
// remote port — must NOT count as connections anymore.
func TestUDPRepliesNotConnFlood(t *testing.T) {
	d, out, clk := newTestDetector(t, detectCfgFromEnv())

	for lp := 50000; lp < 50025; lp++ {
		f := flow("1.1.1.1", 53, 100) // remote port 53
		f.SrcPort = lp                // our ephemeral query port
		f.Proto = "udp"
		d.Observe(f)
	}
	rollover(clk, d, 11)

	for _, th := range drain(t, out) {
		if th.Kind == "Connection Flood" {
			t.Fatal("DNS reply traffic wrongly flagged as connection flood")
		}
	}
}

func TestInboundVolumeSpikeDetected(t *testing.T) {
	cfg := detectCfgFromEnv()
	d, out, clk := newTestDetector(t, cfg)

	d.Observe(flow("5.5.5.5", 80, cfg.VolumeAttack))
	rollover(clk, d, 11)

	found := false
	for _, th := range drain(t, out) {
		if th.Kind == "Inbound Volume Spike" && th.Src == "5.5.5.5" {
			found = true
			if th.Severity != "critical" {
				t.Errorf("expected critical, got %s", th.Severity)
			}
		}
	}
	if !found {
		t.Fatal("inbound volume spike not detected")
	}
}

func TestVolumeSpikeMedium(t *testing.T) {
	cfg := detectCfgFromEnv()
	d, out, clk := newTestDetector(t, cfg)

	// between susp and attack thresholds -> medium Volume Spike
	d.Observe(flow("9.8.7.6", 443, cfg.VolumeSusp))
	rollover(clk, d, 11)

	found := false
	for _, th := range drain(t, out) {
		if th.Kind == "Volume Spike" && th.Src == "9.8.7.6" {
			found = true
			if th.Severity != "medium" {
				t.Errorf("expected medium, got %s", th.Severity)
			}
		}
	}
	if !found {
		t.Fatal("volume spike not detected")
	}
}

func TestCooldownSuppresses(t *testing.T) {
	cfg := detectCfgFromEnv()
	d, out, clk := newTestDetector(t, cfg)

	// burst #1
	d.Observe(flow("4.4.4.4", 80, cfg.VolumeAttack))
	rollover(clk, d, 11)
	if n := len(drain(t, out)); n == 0 {
		t.Fatal("first burst should emit a threat")
	}

	// burst #2 ten seconds later — still inside the 30s cooldown
	d.Observe(flow("4.4.4.4", 80, cfg.VolumeAttack))
	rollover(clk, d, 10)
	if n := len(drain(t, out)); n != 0 {
		t.Fatalf("cooldown failed: %d threats leaked through", n)
	}
}

func TestCooldownExpires(t *testing.T) {
	cfg := detectCfgFromEnv()
	d, out, clk := newTestDetector(t, cfg)

	d.Observe(flow("3.3.3.3", 80, cfg.VolumeAttack))
	rollover(clk, d, 11)
	drain(t, out)

	// after cooldown expiry (>30s since first emit) the same src re-fires
	d.Observe(flow("3.3.3.3", 80, cfg.VolumeAttack))
	rollover(clk, d, 45)

	found := false
	for _, th := range drain(t, out) {
		if th.Kind == "Inbound Volume Spike" && th.Src == "3.3.3.3" {
			found = true
		}
	}
	if !found {
		t.Fatal("threat should re-fire after cooldown expiry")
	}
}

func TestNormalTrafficSilent(t *testing.T) {
	d, out, clk := newTestDetector(t, detectCfgFromEnv())

	// modest traffic: few ports, small volumes
	d.Observe(flow("2.2.2.2", 443, 5000))
	d.Observe(flow("2.2.2.2", 80, 5000))
	rollover(clk, d, 11)

	if got := drain(t, out); len(got) != 0 {
		t.Fatalf("expected silence, got %+v", got)
	}
}

func TestBeaconingDetected(t *testing.T) {
	d, out, clk := newTestDetector(t, detectCfgFromEnv())

	// callbacks every 30s, 8 times — perfectly regular (sd = 0)
	base := 1700000000.0
	for i := 0; i < 8; i++ {
		f := flow("7.3.3.7", 4444, 100)
		f.TS = base + float64(i)*30
		ts := f.TS
		d.nowFn = func() time.Time { return time.Unix(int64(ts), 0) }
		d.Observe(f)
	}
	// advance past window to flush
	clk.t = clk.t.Add(40 * time.Second)
	d.Observe(flow("8.8.8.8", 80, 100))

	found := false
	for _, th := range drain(t, out) {
		if th.Kind == "Beaconing" && th.Src == "7.3.3.7" {
			found = true
		}
	}
	if !found {
		t.Fatal("beaconing not detected")
	}
}

func TestIrregularNotBeacon(t *testing.T) {
	d, out, clk := newTestDetector(t, detectCfgFromEnv())

	// irregular gaps: 10s, 60s, 15s, 120s, 30s — high variance
	gaps := []float64{10, 60, 15, 120, 30, 45}
	t0 := 1700000000.0
	ts := t0
	for i, g := range gaps {
		f := flow("6.1.1.6", 443, 100)
		f.TS = ts
		ts += g
		cur := ts
		d.nowFn = func() time.Time { return time.Unix(int64(cur), 0) }
		_ = i
		d.Observe(f)
	}
	clk.t = clk.t.Add(200 * time.Second)
	d.Observe(flow("8.8.8.8", 80, 100))

	for _, th := range drain(t, out) {
		if th.Kind == "Beaconing" && th.Src == "6.1.1.6" {
			t.Fatal("irregular traffic wrongly flagged as beacon")
		}
	}
}
