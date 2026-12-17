// NetScope agent — userspace loader for the XDP flow tracker.
//
// Linux-only (kernel eBPF). Attaches the XDP program to an interface,
// polls the kernel LRU flow map every window, computes per-flow deltas,
// tags volume-based anomalies (preview of Phase 4 detection), and batches
// flows to the ingestion service.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// ---- mirrors bpf/flowtrack.bpf.c (packed C structs, parsed manually) ----

const keyLen = 13 // src_ip(4) dst_ip(4) src_port(2) dst_port(2) proto(1)
const valLen = 32 // bytes(8) packets(8) first_ns(8) last_ns(8)

type flowKey struct {
	SrcIP   net.IP
	DstIP   net.IP
	SrcPort uint16
	DstPort uint16
	Proto   uint8
}

type flowVal struct {
	Bytes   uint64
	Packets uint64
	FirstNS uint64
	LastNS  uint64
}

func parseKey(raw []byte) flowKey {
	return flowKey{
		SrcIP:   net.IP(append([]byte(nil), raw[0:4]...)),
		DstIP:   net.IP(append([]byte(nil), raw[4:8]...)),
		SrcPort: binary.BigEndian.Uint16(raw[8:10]),
		DstPort: binary.BigEndian.Uint16(raw[10:12]),
		Proto:   raw[12],
	}
}

func parseVal(raw []byte) flowVal {
	// eBPF map memory is HOST-endian (little-endian on x86/arm64) — the C
	// struct scalars (__u64) must be parsed little-endian. (IPs/ports in the
	// key are network-order and stay big-endian.)
	return flowVal{
		Bytes:   binary.LittleEndian.Uint64(raw[0:8]),
		Packets: binary.LittleEndian.Uint64(raw[8:16]),
		FirstNS: binary.LittleEndian.Uint64(raw[16:24]),
		LastNS:  binary.LittleEndian.Uint64(raw[24:32]),
	}
}

func keyID(raw []byte) string {
	return strings.ToLower(fmt.Sprintf("%x", raw))
}

// ---- exported flow (matches ingestion Flow shape) ----

type flowOut struct {
	ID         string  `json:"id"`
	Src        string  `json:"src"`
	SrcPort    int     `json:"srcPort,omitempty"`
	SrcCountry string  `json:"srcCountry"` // ingestion enriches via GeoLite2
	Port       int     `json:"port"`
	Vol        int64   `json:"vol"`
	Pkts       int64   `json:"pkts,omitempty"` // real packet delta for PPS/packet-size
	Type       string  `json:"type"`
	Source     string  `json:"source"` // agent (eBPF/XDP)
	Dir        string  `json:"dir"`    // "in" — XDP only sees ingress traffic
	Proto      string  `json:"proto,omitempty"`
	Sensor     string  `json:"sensor,omitempty"`
	TS         float64 `json:"ts"`
	Lat        float64 `json:"lat"`
	Lon        float64 `json:"lon"`
}

// windowDelta computes the per-window delta of a monotonic counter: the
// difference when the flow was seen in the previous window, else the full
// current value (first observation).
func windowDelta(prev, cur uint64, seen bool) int64 {
	if !seen {
		return int64(cur)
	}
	return int64(cur) - int64(prev)
}

// ---- config ----

type config struct {
	iface     string
	bpfObject string
	ingestURL string
	window    time.Duration
	idleAfter time.Duration
	suspBps   int64 // per-src bytes/sec thresholds (volume preview of Phase 4)
	attackBps int64
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func int64Env(k string, def int64) int64 {
	var n int64
	if _, err := fmt.Sscanf(envOr(k, fmt.Sprint(def)), "%d", &n); err != nil || n <= 0 {
		return def
	}
	return n
}

func loadConfig() config {
	return config{
		iface:     envOr("IFACE", "eth0"),
		bpfObject: envOr("BPF_OBJECT", "/opt/netscope/flowtrack_bpfel.o"),
		ingestURL: envOr("INGEST_URL", "http://ingestion:9100/v1/flows"),
		window:    time.Duration(int64Env("WINDOW_MS", 1000)) * time.Millisecond,
		idleAfter: time.Duration(int64Env("IDLE_S", 30)) * time.Second,
		suspBps:   int64Env("SUSP_BPS", 500_000),     // 500 KB/s per src
		attackBps: int64Env("ATTACK_BPS", 2_000_000), // 2 MB/s per src
	}
}

// ---- runtime state ----

type lastSeen struct {
	bytes, packets uint64
	misses         int // consecutive windows with zero delta
}

type exportItem struct {
	keyRaw    []byte
	delta     int64
	deltaPkts int64
	src       string
}

var unixEpochStart = time.Unix(0, 0)

func main() {
	cfg := loadConfig()
	log.Printf("[agent] iface=%s object=%s ingest=%s window=%s", cfg.iface, cfg.bpfObject, cfg.ingestURL, cfg.window)

	// 1) load the compiled kernel object
	spec, err := ebpf.LoadCollectionSpec(cfg.bpfObject)
	if err != nil {
		log.Fatalf("load BPF spec: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.Fatalf("create collection: %v", err)
	}
	defer coll.Close()

	prog := coll.Programs["xdp_flowtrack"]
	flowsMap := coll.Maps["flows"]
	wanMap := coll.Maps["cfg_wan_ip"]
	blockMap := coll.Maps["blocklist"]
	qMap := coll.Maps["cfg_quarantine"]
	if prog == nil || flowsMap == nil || wanMap == nil || blockMap == nil || qMap == nil {
		log.Fatal("kernel object missing expected programs/maps")
	}

	// optional WAN-IP focus filter (kernel-side, zero overhead for misses)
	if wan := os.Getenv("WAN_IP"); wan != "" {
		ip := net.ParseIP(wan)
		if ip == nil || ip.To4() == nil {
			log.Fatalf("bad WAN_IP %q", wan)
		}
		var zero uint32
		if err := wanMap.Put(zero, binary.BigEndian.Uint32(ip.To4())); err != nil {
			log.Fatalf("set WAN_IP: %v", err)
		}
		log.Printf("[agent] kernel filter: dst WAN IP %s only", wan)
	}

	// 2) attach (generic/SKB mode is the portable default; XDP_MODE=drv for native)
	// resolve interface name -> index
	iface, err := net.InterfaceByName(cfg.iface)
	if err != nil {
		log.Fatalf("interface %s: %v", cfg.iface, err)
	}
	l, err := link.AttachXDP(link.XDPOptions{
		Program:   prog,
		Interface: iface.Index,
		Flags:     xdpFlags(),
	})
	if err != nil {
		log.Fatalf("attach XDP to %s: %v", cfg.iface, err)
	}
	defer l.Close()
	log.Printf("[agent] XDP attached to %s (%s mode)", cfg.iface, envOr("XDP_MODE", "generic"))

	// graceful shutdown context (shared by rule sync + poll loop)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// firewall rule sync: API rules → kernel LPM blocklist (XDP_DROP)
	go runRuleSync(ctx, blockMap, qMap,
		envOr("FIREWALL_URL", "http://localhost:8000/api/firewall"),
		time.Duration(int64Env("FW_SYNC_S", 5))*time.Second)

	// 4) poll loop
	ticker := time.NewTicker(cfg.window)
	defer ticker.Stop()

	prev := map[string]lastSeen{}
	client := &http.Client{Timeout: 5 * time.Second}

	for {
		select {
		case <-ctx.Done():
			log.Println("[agent] shutting down")
			return
		case <-ticker.C:
		}

		idleWindows := int(cfg.idleAfter / cfg.window)
		if idleWindows < 1 {
			idleWindows = 1
		}

		var (
			batch   []flowOut
			exports []exportItem
			perSrc  = map[string]int64{}
		)

		it := flowsMap.Iterate()
		var kRaw [keyLen]byte
		var vRaw [valLen]byte
		for it.Next(&kRaw, &vRaw) {
			id := keyID(kRaw[:])
			k := parseKey(kRaw[:])
			v := parseVal(vRaw[:])

			p, seen := prev[id]
			dBytes := windowDelta(p.bytes, v.Bytes, seen)
			dPkts := windowDelta(p.packets, v.Packets, seen)

			if dBytes > 0 {
				prev[id] = lastSeen{v.Bytes, v.Packets, 0}
				perSrc[k.SrcIP.String()] += dBytes
				exports = append(exports, exportItem{
					keyRaw:    append([]byte(nil), kRaw[:]...),
					delta:     dBytes,
					deltaPkts: dPkts,
					src:       k.SrcIP.String(),
				})
				continue
			}

			// no new bytes this window: count the miss, evict after idleAfter
			if seen {
				p.misses++
				prev[id] = p
				if p.misses >= idleWindows {
					delete(prev, id)
					_ = flowsMap.Delete(append([]byte(nil), kRaw[:]...))
				}
			} else {
				// seen in map but zero bytes and never exported — drop noise
				delete(prev, id)
				_ = flowsMap.Delete(append([]byte(nil), kRaw[:]...))
			}
		}
		if err := it.Err(); err != nil {
			log.Printf("[agent] map iterate: %v", err)
		}

		// tag by per-src window rate (preview of Phase 4 detection)
		winSec := cfg.window.Seconds()
		tag := func(src string) string {
			bps := perSrc[src] / int64(winSec)
			switch {
			case bps >= cfg.attackBps:
				return "attack"
			case bps >= cfg.suspBps:
				return "susp"
			default:
				return "normal"
			}
		}

		for _, e := range exports {
			k := parseKey(e.keyRaw)
			batch = append(batch, flowOut{
				ID:      keyID(e.keyRaw),
				Src:     k.SrcIP.String(),
				SrcPort: int(k.SrcPort),
				Port:    int(k.DstPort),
				Vol:     e.delta,
				Pkts:    e.deltaPkts,
				Type:    tag(e.src),
				Source:  "agent",
				Dir:     "in",
				Proto:   protoName(int(k.Proto)),
				Sensor:  envOr("SENSOR_ID", "xdp-agent"),
				TS:      float64(time.Now().UnixMilli()) / 1000,
			})
		}

		if len(batch) > 0 {
			sort.Slice(batch, func(i, j int) bool { return batch[i].Vol > batch[j].Vol })
			if err := postFlows(client, cfg.ingestURL, batch); err != nil {
				log.Printf("[agent] ingest post: %v", err)
			} else {
				log.Printf("[agent] exported %d flows", len(batch))
			}
		}

		// prev map safety valve
		if len(prev) > 1_000_000 {
			prev = map[string]lastSeen{}
		}
	}
}

// protoName maps the kernel IP protocol number to a name.
func protoName(p int) string {
	if p == 17 {
		return "udp"
	}
	if p == 6 {
		return "tcp"
	}
	return "other"
}

func xdpFlags() link.XDPAttachFlags {
	switch strings.ToLower(os.Getenv("XDP_MODE")) {
	case "drv", "native":
		return link.XDPDriverMode
	default:
		return link.XDPGenericMode
	}
}

func postFlows(client *http.Client, url string, batch []flowOut) error {
	body, err := json.Marshal(map[string]any{"flows": batch})
	if err != nil {
		return err
	}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("ingest status %d", resp.StatusCode)
	}
	return nil
}
