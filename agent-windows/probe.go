package main

// DeepInspect: a one-time, user-initiated ICMP probe burst toward a specific
// remote IP — street-level geolocation methods (Octant, Structured Bazooka,
// Wang et al. NSDI'11) adapted honestly to a single vantage point. It produces
// MEASUREMENTS + named evidence, never a synthesized position:
//
//  1. RTT ranging     — 10 echoes, MIN RTT (min removes queueing noise).
//                       Hard physics: claimed_geo_distance ≤ minRtt × 100 km/ms × 1.6.
//  2. Path discovery  — ICMP traceroute TTL 1→15 with per-hop IP + PTR.
//  3. Landmark bracketing — single-location landmarks (DigitalOcean speedtest
//     endpoints; NOT anycast) whose RTTs bracket the target's RTT.
//
// ~25 ICMP packets per run, only when the user clicks. All loops guarded.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
	"unsafe"
)

type probeHop struct {
	IP    string  `json:"ip"`
	PTR   string  `json:"ptr,omitempty"`
	RTTMs float64 `json:"rttMs"`
}

type probeLandmark struct {
	Name  string  `json:"name"` // "sgp1 (Singapore)"
	IP    string  `json:"ip"`
	RTTMs float64 `json:"rttMs"`
}

type probeResult struct {
	IP        string          `json:"ip"`
	MinRttMs  float64         `json:"minRttMs"` // -1 = no replies at all
	MaxKm     float64         `json:"maxKm"`    // minRtt × 100 × 1.6
	Hops      []probeHop      `json:"hops"`
	Landmarks []probeLandmark `json:"landmarks"`
	TS        float64         `json:"ts"`
}

// Landmark endpoints: AWS S3 *regional* endpoints are anchored to a single
// region's datacenters — geo-stable, DNS-resolvable at probe time, and they
// answer ICMP (verified live). NOT anycast resolvers, which are useless as
// landmarks.
var probeLandmarks = []struct {
	domain string
	label  string
}{
	{"s3.ap-southeast-1.amazonaws.com", "Singapore (S3 ap-southeast-1)"},
	{"s3.ap-south-1.amazonaws.com", "Mumbai (S3 ap-south-1)"},
	{"s3.eu-west-1.amazonaws.com", "Ireland (S3 eu-west-1)"},
	{"s3.us-east-1.amazonaws.com", "Virginia (S3 us-east-1)"},
}

const (
	probeEchoCount     = 10
	probeEchoTimeout   = 800 // ms
	probeEchoGap       = 180 // ms between ranging echoes (burst rate limits!)
	probeMaxTTL        = 15
	probeTTLTimeout    = 900 // ms per hop probe
	probeTTLPace       = 250 // ms between TTL probes
	probeMaxHopsSilent = 4   // stop after this many consecutive no-replies
)

// DeepProbe runs the full burst (~10 s worst case). Everything best-effort:
// a landmark DNS failure or a silent router degrades the report, never the run.
// The background RTT engine is paused for the duration — on CGNAT uplinks the
// ISP rate-limits NEW ICMP flows, and the probe must own that budget.
func DeepProbe(handle uintptr, ipStr string) probeResult {
	rtts.setPaused(true)
	defer rtts.setPaused(false)
	ip := net.ParseIP(ipStr)
	res := probeResult{IP: ipStr, MinRttMs: -1, MaxKm: 0}
	if ip == nil || ip.To4() == nil {
		return res
	}

	// 1) RTT ranging — 10 echoes, keep the MIN (paced: bursts get rate-limited)
	minMs := -1.0
	for i := 0; i < probeEchoCount; i++ {
		if ms, ok := icmpPing(handle, ipStr); ok {
			if ms, ok = plausibleRTT(ms, true); ok && (minMs < 0 || ms < minMs) {
				minMs = ms
			}
		}
		time.Sleep(probeEchoGap * time.Millisecond)
	}
	res.MinRttMs = minMs
	if minMs >= 0 {
		res.MaxKm = minMs * 100.0 * 1.6 // light-in-fiber constraint, ×1.6 detour tolerance
	}

	// 2) path discovery — ICMP traceroute with TTL 1→15
	dest := binary.LittleEndian.Uint32(ip.To4())
	payload := make([]byte, pingPayloadSize)
	for i := range payload {
		payload[i] = byte('p' + i%16)
	}
	consecutiveSilent := 0
	for ttl := 1; ttl <= probeMaxTTL; ttl++ {
		hopIP, ms, ok := icmpPingTTL(handle, dest, ttl, payload)
		if !ok || hopIP == "" {
			consecutiveSilent++
			if consecutiveSilent >= probeMaxHopsSilent {
				break
			}
		} else {
			consecutiveSilent = 0
			h := probeHop{IP: hopIP, RTTMs: ms}
			if names, err := net.LookupAddr(hopIP); err == nil && len(names) > 0 {
				h.PTR = names[0]
			}
			res.Hops = append(res.Hops, h)
			if hopIP == ipStr { // reached the target — stop early
				break
			}
		}
		time.Sleep(probeTTLPace * time.Millisecond)
	}

	// 3) landmark bracketing — three echoes per landmark (AWS rate-limits ICMP
	// per destination), keep the min
	for _, lm := range probeLandmarks {
		addrs, err := net.LookupIP(lm.domain)
		if err != nil {
			continue
		}
		lmIP := ""
		for _, a := range addrs {
			if v4 := a.To4(); v4 != nil {
				lmIP = v4.String()
				break
			}
		}
		if lmIP == "" {
			continue
		}
		bestMs := -1.0
		for i := 0; i < 3; i++ {
			if ms, ok := icmpPingTimeout(handle, lmIP, probeEchoTimeout); ok {
				if ms, ok = plausibleRTT(ms, true); ok && (bestMs < 0 || ms < bestMs) {
					bestMs = ms
				}
			}
			time.Sleep(probeEchoGap * time.Millisecond)
		}
		if bestMs >= 0 {
			res.Landmarks = append(res.Landmarks, probeLandmark{Name: lm.label, IP: lmIP, RTTMs: bestMs})
		}
		time.Sleep(probeEchoGap * time.Millisecond)
	}

	res.TS = float64(time.Now().UnixMilli()) / 1000
	return res
}

// icmpPingTTL sends one echo with a TTL cap (IP_OPTION_INFORMATION passed as
// IcmpSendEcho's RequestOptions). Returns the responding router's IP + RTT.
// On x64 IP_OPTION_INFORMATION is: Ttl@0, Tos@1, Flags@2, OptionsSize@3,
// OptionsData@8 (pointer) — 16 bytes total.
func icmpPingTTL(handle uintptr, destIP uint32, ttl int, payload []byte) (string, float64, bool) {
	opts := make([]byte, 16)
	opts[0] = byte(ttl) // Ttl at offset 0; Tos/Flags/OptionsSize stay 0
	reply := make([]byte, 512)
	ret, _, _ := procIcmpSendEcho.Call(
		handle,
		uintptr(destIP),
		uintptr(unsafe.Pointer(&payload[0])),
		uintptr(len(payload)),
		uintptr(unsafe.Pointer(&opts[0])), // RequestOptions
		uintptr(unsafe.Pointer(&reply[0])),
		uintptr(len(reply)),
		uintptr(probeTTLTimeout),
	)
	if ret == 0 {
		return "", 0, false
	}
	status, rtt, ok := parseEchoReply(reply)
	if !ok {
		return "", 0, false
	}
	switch status {
	case 0, 11013, 11014: // IP_SUCCESS or TTL expired (transit / assembly) — a router answered
		addr := binary.LittleEndian.Uint32(reply[0:4])
		hopIP := fmt.Sprintf("%d.%d.%d.%d", addr&0xff, (addr>>8)&0xff, (addr>>16)&0xff, (addr>>24)&0xff)
		return hopIP, float64(rtt), true
	}
	return "", 0, false
}

// probeQueueLoop polls the API every 2 s for queued requests, runs them,
// posts the measurements back. Runs only while the collector is up.
func probeQueueLoop(cfg config) {
	hostname, _ := os.Hostname()
	client := &http.Client{Timeout: 8 * time.Second}
	for {
		resp, err := client.Get(cfg.apiURL + "/api/deep-inspect/queue?hostname=" + hostname)
		if err != nil {
			time.Sleep(2 * time.Second)
			continue
		}
		var q struct {
			IP string `json:"ip"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&q)
		resp.Body.Close()
		if err != nil || q.IP == "" {
			time.Sleep(2 * time.Second)
			continue
		}

		// own ICMP handle — the rtt loop's handle stays single-purpose
		// (LazyProc.Call err is non-nil even on success — judge by h only)
		h, _, _ := procIcmpCreateFile.Call()
		if h == 0 || h == ^uintptr(0) {
			time.Sleep(2 * time.Second)
			continue
		}
		res := DeepProbe(h, q.IP)
		postJSON(httpClient, cfg.apiURL+"/api/deep-inspect/result", res)
		time.Sleep(2 * time.Second)
	}
}
