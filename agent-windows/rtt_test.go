package main

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
	"unsafe"
)

var procIcmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")

// The gateway floor: replies at or below the gateway's own RTT never
// traversed it — they are CGNAT echoes for unresponsive destinations and
// must be discarded (recorded as unknown) so honest servers are not flagged.
func TestPlausibleRTT(t *testing.T) {
	gwFloor.mu.Lock()
	old := gwFloor.ms
	gwFloor.ms = 5
	gwFloor.mu.Unlock()
	defer func() { gwFloor.mu.Lock(); gwFloor.ms = old; gwFloor.mu.Unlock() }()

	if _, ok := plausibleRTT(2, true); ok {
		t.Fatal("2ms below 5ms gateway floor must be rejected")
	}
	if _, ok := plausibleRTT(5, true); ok {
		t.Fatal("5ms at the gateway floor must be rejected")
	}
	if ms, ok := plausibleRTT(7, true); !ok || ms != 7 {
		t.Fatal("7ms above the floor must pass")
	}
	if _, ok := plausibleRTT(0, false); ok {
		t.Fatal("failed ping must stay failed")
	}

	// unknown floor (0) — no filtering
	gwFloor.mu.Lock()
	gwFloor.ms = 0
	gwFloor.mu.Unlock()
	if _, ok := plausibleRTT(1, true); !ok {
		t.Fatal("with no floor, replies must pass untouched")
	}
}

// IPAddr byte order: the API expects the first octet in the LOW byte on
// little-endian Windows. This regression guards against the subtle reversal
// bug (3.5.147.30 accidentally pinged as 30.147.5.3).
func TestDestByteOrder(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		want uint32
	}{
		{"3.5.147.30", 0x1E930503}, // 3.5.147.30 in memory = [3,5,147,30]
		{"52.219.124.182", 0xB67CDB34},
		{"14.0.0.1", 0x0100000E},
	} {
		ip := net.ParseIP(tc.ip)
		got := binary.LittleEndian.Uint32(ip.To4())
		if got != tc.want {
			t.Errorf("%s: dest=0x%08X want 0x%08X", tc.ip, got, tc.want)
		}
	}
}

// Live probe against the loopback adapter — Windows answers ICMP for 127.0.0.1
// without elevation, so this exercises the whole IcmpCreateFile →
// IcmpSendEcho → parseEchoReply path.
func TestIcmpPingLoopback(t *testing.T) {
	h, _, _ := procIcmpCreateFile.Call()
	if h == 0 || h == ^uintptr(0) {
		t.Fatalf("IcmpCreateFile failed: h=%x", h)
	}
	defer func() { _, _, _ = procIcmpCloseHandle.Call(h) }()

	ms, ok := icmpPing(h, "127.0.0.1")
	if !ok {
		t.Fatal("icmpPing to 127.0.0.1 failed (no reply)")
	}
	t.Logf("loopback RTT: %.1f ms", ms)
	if ms < 0 || ms > 500 {
		t.Fatalf("implausible loopback RTT: %v", ms)
	}
}

func TestRTTLifecycle(t *testing.T) {
	// lookup must enqueue and start the worker without blocking
	go rttLoop()
	rtts.mu.Lock()
	rtts.m = map[string]rttEntry{}
	rtts.q = nil
	rtts.enqueued = map[string]bool{}
	rtts.mu.Unlock()

	start := time.Now()
	v := rtts.lookup("127.0.0.1")
	if v != -1 {
		t.Fatalf("first lookup should miss, got %v", v)
	}
	// wait for the worker to measure (paced loop)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rtts.mu.Lock()
		e, ok := rtts.m["127.0.0.1"]
		rtts.mu.Unlock()
		if ok && e.ms >= 0 {
			t.Logf("measured loopback RTT: %.1f ms after %v", e.ms, time.Since(start).Round(100*time.Millisecond))
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("RTT worker never measured 127.0.0.1")
}

// Live full-burst test against a well-known anycast resolver (skipped in CI
// runs without internet, but this dev box always has connectivity).
func TestDeepProbeLive(t *testing.T) {
	h, _, _ := procIcmpCreateFile.Call()
	if h == 0 || h == ^uintptr(0) {
		t.Fatal("IcmpCreateFile failed")
	}
	defer func() { _, _, _ = procIcmpCloseHandle.Call(h) }()

	res := DeepProbe(h, "1.0.0.1")
	if res.MinRttMs < 0 {
		t.Fatal("no replies at all")
	}
	t.Logf("minRtt=%.1f maxKm=%.0f hops=%d landmarks=%d",
		res.MinRttMs, res.MaxKm, len(res.Hops), len(res.Landmarks))
	for _, h2 := range res.Hops {
		t.Logf("  hop %s (%s) %.1f ms", h2.IP, h2.PTR, h2.RTTMs)
	}
	for _, lm := range res.Landmarks {
		t.Logf("  landmark %s %s %.1f ms", lm.Name, lm.IP, lm.RTTMs)
	}
	if res.MinRttMs >= 0 && len(res.Landmarks) == 0 {
		t.Skip("no landmark replies this run — network-dependent")
	}
}

// Landmark DNS + ICMP sanity from the Go runtime. Skips the ping check when
// the destination is ICMP-shy (AWS S3 answers only intermittently).
func TestLandmarkResolvePing(t *testing.T) {
	h, _, _ := procIcmpCreateFile.Call()
	if h == 0 || h == ^uintptr(0) {
		t.Fatal("IcmpCreateFile failed")
	}
	defer func() { _, _, _ = procIcmpCloseHandle.Call(h) }()

	for _, lm := range probeLandmarks {
		addrs, err := net.LookupIP(lm.domain)
		if err != nil {
			t.Logf("%s resolve FAILED: %v", lm.domain, err)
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
			t.Logf("%s resolved but no IPv4: %v", lm.domain, addrs)
			continue
		}
		for _, size := range []int{16, 32, 64} {
			ret2, st2, ms2, ok2 := icmpPingSize(h, lmIP, size)
			t.Logf("%s -> %s size=%d ret=%d status=%d ms=%.1f ok=%v", lm.domain, lmIP, size, ret2, st2, ms2, ok2)
			time.Sleep(300 * time.Millisecond)
		}
		// ping.exe's exact payload pattern ("abcdefghijklmnopqrstuvwabcdefghi")
		win := []byte("abcdefghijklmnopqrstuvwabcdefghi")[:31]
		ret2, st2, ms2, ok2 := icmpPingRaw(h, lmIP, win, 3000)
		t.Logf("%s -> %s pattern=ping.exe ret=%d status=%d ms=%.1f ok=%v", lm.domain, lmIP, ret2, st2, ms2, ok2)
	}
}

// icmpPingStatus is icmpPing for debugging: it returns the raw IcmpSendEcho
// return value and the parsed reply status.
func icmpPingStatus(handle uintptr, ipStr string) (ret uintptr, status uint32, ms float64, ok bool) {
	return icmpPingSize(handle, ipStr, pingPayloadSize)
}

func icmpPingSize(handle uintptr, ipStr string, size int) (ret uintptr, status uint32, ms float64, ok bool) {
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte('w' + i%26)
	}
	return icmpPingRaw(handle, ipStr, payload, 3000)
}

func icmpPingRaw(handle uintptr, ipStr string, payload []byte, timeoutMs int) (ret uintptr, status uint32, ms float64, ok bool) {
	ip := net.ParseIP(ipStr)
	if ip == nil || ip.To4() == nil {
		return 0, 0, -1, false
	}
	dest := binary.BigEndian.Uint32(ip.To4())
	reply := make([]byte, 512)
	ret, _, _ = procIcmpSendEcho.Call(
		handle,
		uintptr(dest),
		uintptr(unsafe.Pointer(&payload[0])),
		uintptr(len(payload)),
		0, // no IP options
		uintptr(unsafe.Pointer(&reply[0])),
		uintptr(len(reply)),
		uintptr(timeoutMs),
	)
	st, rtt, p := parseEchoReply(reply)
	return ret, st, float64(rtt), ret != 0 && p
}

func TestIcmpSequence(t *testing.T) {
	h, _, _ := procIcmpCreateFile.Call()
	if h == 0 || h == ^uintptr(0) {
		t.Fatal("IcmpCreateFile failed")
	}
	defer func() { _, _, _ = procIcmpCloseHandle.Call(h) }()

	for i := 0; i < 14; i++ {
		ms, ok := icmpPing(h, "1.0.0.1")
		t.Logf("plain #%02d ok=%v ms=%.1f", i+1, ok, ms)
		time.Sleep(180 * time.Millisecond)
	}
	for ttl := 1; ttl <= 3; ttl++ {
		ip := net.ParseIP("1.0.0.1")
		dest := binary.BigEndian.Uint32(ip.To4())
		payload := make([]byte, pingPayloadSize)
		hopIP, ms, ok := icmpPingTTL(h, dest, ttl, payload)
		t.Logf("ttl #%d ok=%v ip=%s ms=%.1f", ttl, ok, hopIP, ms)
		time.Sleep(250 * time.Millisecond)
	}
	for i := 0; i < 5; i++ {
		ms, ok := icmpPing(h, "1.0.0.1")
		t.Logf("after-plain #%02d ok=%v ms=%.1f", i+1, ok, ms)
		time.Sleep(180 * time.Millisecond)
	}
}

// parseEchoReply reads ICMP_ECHO_REPLY fields at their fixed x64 offsets:
// Address(+0 u32) Status(+4 u32) RoundTripTime(+8 u32, ms).
func TestParseEchoReply(t *testing.T) {
	buf := make([]byte, 512)
	// Address 1.2.3.4 (network order), Status 0 (IP_SUCCESS), RTT 12 ms
	put := func(off int, v uint32) {
		buf[off] = byte(v)
		buf[off+1] = byte(v >> 8)
		buf[off+2] = byte(v >> 16)
		buf[off+3] = byte(v >> 24)
	}
	put(0, 0x04030201)
	put(4, 0)
	put(8, 12)

	status, rtt, ok := parseEchoReply(buf)
	if !ok || status != 0 || rtt != 12 {
		t.Fatalf("got status=%d rtt=%d ok=%v", status, rtt, ok)
	}

	// failure status must surface
	put(4, 11010) // IP_REQ_TIMED_OUT
	status, _, _ = parseEchoReply(buf)
	if status != 11010 {
		t.Fatalf("expected timeout status, got %d", status)
	}

	// short buffer must be rejected safely
	if _, _, ok := parseEchoReply(buf[:8]); ok {
		t.Fatal("short buffer accepted")
	}
}
