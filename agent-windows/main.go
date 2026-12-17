// Who is comming — Windows collector
//
// Captures the host's REAL network traffic (both directions) with a raw IP
// socket + SIO_RCVALL — pure Go, no Npcap required (Administrator needed).
// Reports:
//   - flows      -> ingestion POST /v1/flows     (source: "agent-win")
//   - CPU / MEM  -> API       POST /api/system/report
//   - LAN devices-> API       POST /api/devices/report  (ICMP sweep + ARP)
package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"
)

type config struct {
	ifaceName string
	ingestURL string
	apiURL    string
	sensorID  string
	window    time.Duration
	suspBps   int64
	attackBps int64
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func loadConfig() config {
	host, _ := os.Hostname()
	sensor := envOr("SENSOR_ID", host)
	if sensor == "" {
		sensor = "pc-collector"
	}
	return config{
		ifaceName: envOr("IFACE", ""),
		ingestURL: envOr("INGEST_URL", "http://localhost:9100/v1/flows"),
		apiURL:    envOr("API_URL", "http://localhost:8000"),
		sensorID:  sensor,
		window:    time.Duration(mustInt(envOr("WINDOW_MS", "1000"))) * time.Millisecond,
		suspBps:   int64(mustInt(envOr("SUSP_BPS", "500000"))),
		attackBps: int64(mustInt(envOr("ATTACK_BPS", "2000000"))),
	}
}

func mustInt(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// flowAgg accumulates per-remote-traffic counters between exports.
type flowKey struct {
	remote   string // remote IP
	remoteP  uint16
	localP   uint16
	proto    uint8
	dir      string // "in" | "out"
}

type flowAgg struct {
	bytes   int64
	packets int64
	probe   bool // unsolicited inbound connection attempt
}

type collector struct {
	mu       sync.Mutex
	cur      map[flowKey]*flowAgg
	last     map[flowKey]flowAgg
	// remotes WE contacted recently — inbound SYNs from anyone else are probes
	outboundContacts map[string]time.Time
	// remote IP -> known domain (DNS answers + TLS SNI sniffing)
	dom domainCache
}

func newCollector() *collector {
	return &collector{
		cur:              map[flowKey]*flowAgg{},
		last:             map[flowKey]flowAgg{},
		outboundContacts: map[string]time.Time{},
	}
}

func (c *collector) add(k flowKey, nbytes int, probe bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.cur[k]
	if a == nil {
		a = &flowAgg{}
		c.cur[k] = a
	}
	a.bytes += int64(nbytes)
	a.packets++
	a.probe = a.probe || probe
}

// noteOutbound records a remote we initiated traffic to (10 min memory).
func (c *collector) noteOutbound(remote string) {
	c.mu.Lock()
	c.outboundContacts[remote] = time.Now()
	c.mu.Unlock()
}

// contacted: did WE send anything to this remote in the last 10 minutes?
func (c *collector) contacted(remote string) bool {
	c.mu.Lock()
	t, ok := c.outboundContacts[remote]
	if ok && time.Since(t) > 10*time.Minute {
		delete(c.outboundContacts, remote)
		ok = false
	}
	c.mu.Unlock()
	return ok
}

func main() {
	// keep the console readable on double-click crashes
	defer func() {
		if r := recover(); r != nil {
			log.Printf("PANIC: %v", r)
			waitExit()
		}
	}()

	cfg := loadConfig()
	log.SetFlags(log.LstdFlags | log.Ltime)
	// mirror every log line into collector.log next to the exe — a console
	// window that closes on crash must never take the evidence with it
	if f, err := os.OpenFile("collector.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
		log.SetOutput(io.MultiWriter(os.Stdout, f))
		defer f.Close()
	}
	log.Println("[collector] Who is comming — Windows collector starting (sensor: " + cfg.sensorID + ")")

	hostIP, iface, err := pickInterface(cfg.ifaceName)
	if err != nil {
		fatalWait("[collector] %v", err)
	}
	subnet := subnetOf(hostIP)
	hostIPCache = hostIP
	log.Printf("[collector] interface=%s ip=%s subnet=%s", iface.Name, hostIP, subnet)

	col := newCollector()

	// every background loop runs under a panic guard: one bad packet or
	// syscall hiccup logs + restarts the loop instead of killing the process
	go guardLoop("capture", func() { captureLoop(hostIP, col) })
	go guardLoop("export", func() { exportLoop(cfg, col) })
	go guardLoop("system", func() { systemLoop(cfg) })
	go guardLoop("devices", func() { devicesLoop(cfg, hostIP, subnet) })
	startRTT() // background ICMP RTT measurements for the geo-plausibility engine
	go guardLoop("deepinspect", func() { probeQueueLoop(cfg) })

	select {} // run forever
}

// guardLoop runs fn forever; a panic in fn is logged and fn restarts after a
// short pause. Without this, ONE panicking goroutine silently killed the
// whole collector (console window vanishes, dashboards go stale).
func guardLoop(name string, fn func()) {
	for {
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[panic] %s loop: %v — restarting in 2s", name, r)
				}
			}()
			fn()
		}()
		time.Sleep(2 * time.Second)
	}
}

// pickInterface (see iface.go) resolves the capture adapter.

func subnetOf(ipStr string) string {
	ip := net.ParseIP(ipStr).To4()
	return fmt.Sprintf("%d.%d.%d.0/24", ip[0], ip[1], ip[2])
}
