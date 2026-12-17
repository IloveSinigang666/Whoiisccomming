package main

// Real measured RTT per remote IP, for the geo-plausibility engine:
//   claimed_geo_distance_km ≤ RTT_ms × 100 × 1.6
// (light in fiber ≈ 200,000 km/s round-trip, ~1.6× routing detour tolerance).
// If a geo DB claims Manila→Brisbane (5,600 km) but the measured RTT is 12 ms,
// the claimed geo is provably false — our own measurement outranks the DB.
//
// Measurement is ICMP echo via IcmpSendEcho (iphlpapi): one small packet per
// new remote IP, cached, throttled. Works for TCP and UDP flows alike and
// avoids gambling on TCP_ESTATS struct layouts. Results are stored per IP
// (the path RTT is a property of the destination, not of one connection).
//
// Everything here runs in guarded background loops — a syscall failure must
// never take the export pipeline down.

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"sync"
	"time"
	"unsafe"
)

var (
	procIcmpCreateFile = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpSendEcho   = iphlpapi.NewProc("IcmpSendEcho")
	procGetBestRoute   = iphlpapi.NewProc("GetBestRoute")
)

const (
	rttTTL          = 5 * time.Minute  // a successful measurement lasts this long
	rttFailTTL      = 10 * time.Minute // non-repliers are not retried sooner
	rttPingTimeout  = 800              // ms
	rttQueueCap     = 32               // cap the backlog; drop overflow
	pingPayloadSize = 16
)

type rttEntry struct {
	ms float64
	at time.Time
}

type rttCache struct {
	mu       sync.Mutex
	m        map[string]rttEntry
	q        []string
	enqueued map[string]bool
	handle   uintptr
	paused   bool // deep inspect takes the ICMP new-flow budget while running
}

var rtts = &rttCache{m: map[string]rttEntry{}, enqueued: map[string]bool{}}

// ---- default-gateway RTT floor ----
// Some CGNAT gateways answer ICMP echo for ANY destination that drops pings.
// Such a reply is faster than the gateway's own RTT — physically impossible,
// since every real reply must traverse that gateway. Replies at or below the
// gateway floor are therefore discarded (recorded as unknown), which keeps
// the geo-plausibility check from flagging honest servers as "impossible".
var gwFloor struct {
	mu sync.Mutex
	ms float64 // gateway's own min RTT; 0 = unknown (no filtering)
}

// defaultGateway returns the next hop for internet traffic via GetBestRoute
// (MIB_IPFORWARDROW: dwForwardNextHop at byte offset 12).
func defaultGateway() string {
	row := make([]byte, 56)
	ip := net.ParseIP("8.8.8.8")
	if ip == nil || ip.To4() == nil {
		return ""
	}
	dest := binary.LittleEndian.Uint32(ip.To4())
	r, _, _ := procGetBestRoute.Call(uintptr(dest), 0, uintptr(unsafe.Pointer(&row[0])))
	if r != 0 {
		return ""
	}
	b := row[12:16]
	return fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3])
}

// gatewayFloorLoop keeps the gateway RTT fresh (min of 3 echoes, every 60s).
func gatewayFloorLoop() {
	for {
		if ip := defaultGateway(); ip != "" {
			h, _, _ := procIcmpCreateFile.Call()
			if h != 0 && h != ^uintptr(0) {
				best := -1.0
				for i := 0; i < 3; i++ {
					if ms, ok := icmpPing(h, ip); ok && (best < 0 || ms < best) {
						best = ms
					}
					time.Sleep(200 * time.Millisecond)
				}
				if best >= 0 {
					gwFloor.mu.Lock()
					gwFloor.ms = best
					gwFloor.mu.Unlock()
					log.Printf("[rtt] gateway %s floor %.1f ms", ip, best)
				}
			}
		}
		time.Sleep(60 * time.Second)
	}
}

// plausibleRTT rejects replies that never traversed the first hop.
func plausibleRTT(ms float64, ok bool) (float64, bool) {
	if !ok {
		return -1, false
	}
	gwFloor.mu.Lock()
	floor := gwFloor.ms
	gwFloor.mu.Unlock()
	if floor > 0 && ms < floor+0.5 {
		return -1, false // gateway echo, not the real destination
	}
	return ms, true
}

func rttLoop() {
	for rtts.handle == 0 {
		h, _, _ := procIcmpCreateFile.Call()
		// NOTE: LazyProc.Call's error is non-nil even on ERROR_SUCCESS —
		// judge by the handle only (INVALID_HANDLE_VALUE = all-ones).
		if h != 0 && h != ^uintptr(0) {
			rtts.handle = h
		} else {
			time.Sleep(5 * time.Second)
		}
	}
	for {
		if rtts.isPaused() {
			time.Sleep(300 * time.Millisecond)
			continue
		}
		ip := rtts.next()
		if ip == "" {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		ms, ok := icmpPing(rtts.handle, ip)
		ms, ok = plausibleRTT(ms, ok)
		rtts.record(ip, ms, ok)
		time.Sleep(150 * time.Millisecond) // pace the burst loop
	}
}

// pause/resume — DeepProbe stops the background RTT engine so the probe burst
// gets the ICMP new-destination budget (some CGNATs rate-limit new ICMP flows).
func (c *rttCache) setPaused(p bool) {
	c.mu.Lock()
	c.paused = p
	c.mu.Unlock()
}

func (c *rttCache) isPaused() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.paused
}

// lookup returns the last known RTT in ms, or -1 when unknown. Stale entries
// trigger a re-measure (once per TTL) but still return the old value.
func (c *rttCache) lookup(ip string) float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[ip]; ok {
		ttl := rttTTL
		if e.ms < 0 {
			ttl = rttFailTTL
		}
		if time.Since(e.at) < ttl {
			return e.ms
		}
	}
	c.enqueueLocked(ip)
	return c.lastKnownLocked(ip)
}

// lastKnownLocked returns the cached value even if stale (better than nothing
// for the plausibility check) without scheduling.
func (c *rttCache) lastKnownLocked(ip string) float64 {
	if e, ok := c.m[ip]; ok {
		return e.ms
	}
	return -1
}

func (c *rttCache) enqueueLocked(ip string) {
	if c.enqueued[ip] {
		return
	}
	if len(c.q) >= rttQueueCap {
		return
	}
	c.enqueued[ip] = true
	c.q = append(c.q, ip)
}

// next pops the queue for the measurement worker.
func (c *rttCache) next() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.q) == 0 {
		return ""
	}
	ip := c.q[0]
	c.q = c.q[1:]
	delete(c.enqueued, ip)
	return ip
}

func (c *rttCache) record(ip string, ms float64, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v := ms
	if !ok {
		v = -1
	}
	c.m[ip] = rttEntry{ms: v, at: time.Now()}
}

// icmpPing sends one ICMP echo and returns the measured RTT in ms.
func icmpPing(handle uintptr, ipStr string) (float64, bool) {
	return icmpPingTimeout(handle, ipStr, rttPingTimeout)
}

func icmpPingTimeout(handle uintptr, ipStr string, timeoutMs int) (float64, bool) {
	ip := net.ParseIP(ipStr)
	if ip == nil || ip.To4() == nil {
		return -1, false
	}
	// IPAddr is in NETWORK byte order; on little-endian Windows the u32 the
	// API expects has the address's first octet as its LOW byte.
	dest := binary.LittleEndian.Uint32(ip.To4())
	payload := make([]byte, pingPayloadSize)
	for i := range payload {
		payload[i] = byte('w' + i%26) // identifiable, harmless
	}
	reply := make([]byte, 512)
	ret, _, err := procIcmpSendEcho.Call(
		handle,
		uintptr(dest),
		uintptr(unsafe.Pointer(&payload[0])),
		uintptr(len(payload)),
		0, // no IP options
		uintptr(unsafe.Pointer(&reply[0])),
		uintptr(len(reply)),
		uintptr(timeoutMs),
	)
	if ret == 0 {
		_ = err
		return -1, false
	}
	status, rtt, ok := parseEchoReply(reply)
	if !ok || status != 0 { // 0 = IP_SUCCESS
		return -1, false
	}
	return float64(rtt), true
}

// parseEchoReply extracts (status, rttMs) from an ICMP_ECHO_REPLY buffer —
// split out pure for regression testing of the x64 offsets.
func parseEchoReply(buf []byte) (status uint32, rttMs uint32, ok bool) {
	if len(buf) < 12 {
		return 0, 0, false
	}
	return binary.LittleEndian.Uint32(buf[4:8]), binary.LittleEndian.Uint32(buf[8:12]), true
}

// ensureLoop started from main under a guard.
func startRTT() {
	go guardLoop("rtt", rttLoop)
	go guardLoop("gwfloor", gatewayFloorLoop)
}
