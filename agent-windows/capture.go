package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// captureLoop opens a raw IPv4 socket on the host IP and enables SIO_RCVALL —
// the kernel then delivers EVERY IPv4 packet to/from this host (both
// directions), no Npcap needed. Administrator is required.
func captureLoop(hostIP string, col *collector) {
	host := net.ParseIP(hostIP).To4()

	s, err := windows.WSASocket(windows.AF_INET, windows.SOCK_RAW, windows.IPPROTO_IP, nil, 0, windows.WSA_FLAG_OVERLAPPED)
	if err != nil {
		fatalWait("[capture] raw socket: %v (run as Administrator)", err)
	}

	sa := &windows.SockaddrInet4{Port: 0}
	copy(sa.Addr[:], host)
	if err := windows.Bind(s, sa); err != nil {
		fatalWait("[capture] bind %s: %v (run as Administrator)", hostIP, err)
	}

	// SIO_RCVALL = IOC_IN | IOC_VENDOR | 1 = 0x98000001, RCVMODE=1 (promiscuous-all)
	const sioRcvAll = 0x98000001
	var mode uint32 = 1
	var ret uint32
	dummy := make([]byte, 4)
	err = windows.WSAIoctl(s, sioRcvAll,
		(*byte)(unsafe.Pointer(&mode)), uint32(4),
		&dummy[0], uint32(len(dummy)),
		&ret, nil, 0)
	if err != nil {
		fatalWait("[capture] SIO_RCVALL: %v (Administrator required)", err)
	}
	log.Println("[capture] live — raw IP capture on", hostIP, "(both directions)")

	buf := make([]byte, 65536)
	for {
		n, _, err := windows.Recvfrom(s, buf, 0)
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		parseIPv4(buf[:n], hostIP, col)
	}
}

func unsafePtr(p *uint32) unsafe.Pointer { return unsafe.Pointer(p) }

// parseIPv4 extracts the 5-tuple from one captured packet and accounts it to
// the REMOTE side, so the dashboard's "src" is always the far endpoint.
func parseIPv4(pkt []byte, hostIP string, col *collector) {
	if len(pkt) < 20 {
		return
	}
	if pkt[0]>>4 != 4 {
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return
	}
	proto := pkt[9]
	if proto != 6 && proto != 17 { // TCP | UDP only for port tuples
		return
	}
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if total > len(pkt) {
		total = len(pkt)
	}
	src := net.IP(pkt[12:16]).String()
	dst := net.IP(pkt[16:20]).String()

	l4 := pkt[ihl:]
	if len(l4) < 4 {
		return
	}
	sport := binary.BigEndian.Uint16(l4[0:2])
	dport := binary.BigEndian.Uint16(l4[2:4])

	var remote string
	var remoteP, localP uint16
	var dir string
	var probe bool
	switch {
	case src == hostIP: // outbound: remote is the destination
		remote, remoteP, localP, dir = dst, dport, sport, "out"
		col.noteOutbound(remote)
	case dst == hostIP: // inbound: remote is the source
		remote, remoteP, localP, dir = src, sport, dport, "in"
		// honeypot signal: inbound TCP SYN (connection attempt) from a remote
		// we NEVER contacted = unsolicited probe of this IP — real attacker
		if proto == 6 && len(l4) > 13 && l4[13]&0x02 != 0 && !col.contacted(remote) {
			probe = true
		}
	default:
		return // routed/foreign — not this host's traffic
	}

	// app-layer sniffing (DNS answers + TLS SNI) — only when a payload
	// exists and this isn't a non-first fragment
	if len(pkt) >= 8 {
		frag := binary.BigEndian.Uint16(pkt[6:8]) & 0x1FFF
		if frag == 0 {
			var pl []byte
			switch proto {
			case 17: // UDP
				if len(l4) >= 8 {
					pl = l4[8:]
				}
			case 6: // TCP
				if len(l4) >= 20 {
					if thl := int(l4[12]>>4) * 4; thl >= 20 && len(l4) > thl {
						pl = l4[thl:]
					}
				}
			}
			if len(pl) > 0 {
				sniffPayload(pl, proto, src, dst, hostIP, sport, dport, col)
			}
		}
	}

	col.add(flowKey{remote: remote, remoteP: remoteP, localP: localP, proto: proto, dir: dir}, total, probe)
}

// exportLoop emits per-window byte deltas to ingestion, same shape as the
// eBPF agent but with source "agent-win".
func exportLoop(cfg config, col *collector) {
	ticker := time.NewTicker(cfg.window)
	defer ticker.Stop()
	client := &http.Client{Timeout: 5 * time.Second}

	for range ticker.C {
		col.mu.Lock()
		cur := col.cur
		col.cur = map[flowKey]*flowAgg{}
		col.mu.Unlock()

		winSec := cfg.window.Seconds()
		perDirRemote := map[string]map[string]int64{} // dir -> remote -> bytes
		type exp struct {
			k flowKey
			d int64
			p int64 // packet delta — real PPS/packet-size evidence downstream
			a *flowAgg
		}
		var exports []exp

		for k, a := range cur {
			last := col.last[k]
			d := a.bytes - last.bytes
			if d <= 0 {
				continue
			}
			dP := a.packets - last.packets
			col.last[k] = *a
			if perDirRemote[k.dir] == nil {
				perDirRemote[k.dir] = map[string]int64{}
			}
			perDirRemote[k.dir][k.remote] += d
			exports = append(exports, exp{k: k, d: d, p: dP, a: a})
		}
		// prune stale last-entries
		for k := range col.last {
			if _, live := cur[k]; !live {
				// keep for one more window to compute the final delta, then drop
				col.mu.Lock()
				a := col.cur[k]
				col.mu.Unlock()
				_ = a
				delete(col.last, k)
			}
		}

		if len(exports) == 0 {
			continue
		}

		// process attribution tables for this window (cheap, ~ms)
		procs.refresh()

		// Direction-aware tagging (mirrors the detector's honesty):
		//   inbound  high rate from a remote  → attack (red, blockable)
		//   outbound high rate from YOUR host → susp max (yellow) — the remote
		//   is a DESTINATION, not an attacker; the Data Exfil alert covers it
		tag := func(dir, remote string) string {
			bps := perDirRemote[dir][remote] / int64(winSec)
			if dir == "out" {
				if bps >= cfg.attackBps {
					return "susp"
				}
				return "normal"
			}
			switch {
			case bps >= cfg.attackBps:
				return "attack"
			case bps >= cfg.suspBps:
				return "susp"
			default:
				return "normal"
			}
		}

		now := float64(time.Now().UnixMilli()) / 1000
		flows := make([]map[string]any, 0, len(exports))
		for _, e := range exports {
			t := tag(e.k.dir, e.k.remote)
			if e.a != nil && e.a.probe && t == "normal" {
				t = "susp" // unsolicited inbound probe — at minimum suspicious
			}
			f := map[string]any{
				"id":         fmt.Sprintf("w-%x-%d", hashKey(e.k), time.Now().UnixNano()),
				"src":        e.k.remote,
				"srcPort":    e.k.localP,
				"srcCountry": "", // ingestion enriches (GeoLite2)
				"port":       e.k.remoteP,
				"vol":        e.d,
				"type":       t,
				"source":     "agent-win",
				"dir":        e.k.dir,
				"pkts":       e.p,
				"proto":      protoName(e.k.proto),
				"sensor":     cfg.sensorID,
				"probe":      e.a != nil && e.a.probe,
				"ts":         now,
			}
			if e.k.dir == "out" {
				if name := procs.name(e.k.localP, e.k.proto); name != "" {
					f["proc"] = name // owning process on THIS host (outbound only)
				}
			}
			if dom := col.dom.get(e.k.remote); dom != "" {
				f["domain"] = dom // DNS/SNI-known hostname of the remote
			}
			// real measured RTT (ICMP echo, cached per IP) — drives the
			// geo-plausibility check; -1 = not yet measured
			f["rttMs"] = rtts.lookup(e.k.remote)
			flows = append(flows, f)
		}
		postJSON(client, cfg.ingestURL, map[string]any{"flows": flows})
		log.Printf("[collector] exported %d real flows", len(flows))
	}
}


func protoName(p uint8) string {
	if p == 17 {
		return "udp"
	}
	if p == 6 {
		return "tcp"
	}
	return "other"
}

func hashKey(k flowKey) uint32 {
	h := uint32(2166136261)
	for _, b := range []byte(k.remote) {
		h ^= uint32(b)
		h *= 16777619
	}
	h ^= uint32(k.remoteP) << 8
	h ^= uint32(k.localP)
	h ^= uint32(k.proto) << 16
	return h
}
