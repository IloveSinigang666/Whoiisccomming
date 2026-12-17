package main

import (
	"encoding/json"
	"io"
	"log"
	"math/rand"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Flow is the canonical event shape shared with the API and dashboard.
type Flow struct {
	ID            string  `json:"id"`
	Src           string  `json:"src"`
	SrcPort       int     `json:"srcPort,omitempty"`
	SrcCountry    string  `json:"srcCountry"`
	Port          int     `json:"port"`
	Vol           int64   `json:"vol"`
	Pkts          int64   `json:"pkts,omitempty"`   // real packet count in this window (collectors)
	Type          string  `json:"type"`             // normal | susp | attack
	Source        string  `json:"source"`           // sim | agent | agent-win
	Sensor        string  `json:"sensor,omitempty"` // which collector/agent reported this
	Dir           string  `json:"dir"`              // in | out
	Proto         string  `json:"proto,omitempty"`  // tcp | udp | other
	KnownBad      bool    `json:"knownBad,omitempty"`
	Probe         bool    `json:"probe,omitempty"`         // unsolicited inbound SYN (honeypot signal)
	Isp           string  `json:"isp,omitempty"`           // network owner (enrichment)
	As            string  `json:"as,omitempty"`            // AS number + org
	Proc          string  `json:"proc,omitempty"`          // owning process name (Windows collector)
	Domain        string  `json:"domain,omitempty"`        // DNS/SNI domain seen for this remote
	RttMs         float64 `json:"rttMs,omitempty"`         // real measured RTT (ICMP), -1 unknown
	GeoConfidence string  `json:"geoConfidence,omitempty"` // high | med | low (consensus between geo providers)
	GeoSource     string  `json:"geoSource,omitempty"`     // geofeed | rdns-pop (authoritative refinement)
	TS            float64 `json:"ts"`
	Lat           float64 `json:"lat"`
	Lon           float64 `json:"lon"`
}

func randFloat() float64 { return rand.Float64() }

// collector funnels flows from the HTTP endpoint and the simulator into the
// writer's batching loop, and feeds the detection engine.
type collector struct {
	ch       chan Flow
	threats  chan Threat
	det      *detector
	geo      *geoEnricher
	rng      *rand.Rand
	rngMu    sync.Mutex
	detectOn bool
}

func newCollector(buf int, geo *geoEnricher, det *detector) *collector {
	return &collector{
		ch:       make(chan Flow, buf),
		threats:  make(chan Threat, 256),
		det:      det,
		geo:      geo,
		rng:      rand.New(rand.NewSource(time.Now().UnixNano())),
		detectOn: det != nil,
	}
}

func (c *collector) submit(f Flow) {
	if f.Source == "" {
		f.Source = "agent" // HTTP ingest = a real collector by definition
	}
	if f.Dir == "" {
		f.Dir = "in"
	}
	if f.Sensor == "" {
		switch f.Source {
		case "agent":
			f.Sensor = "xdp-agent"
		case "agent-win":
			f.Sensor = "pc-collector"
		case "honeypot":
			f.Sensor = "honeypot-1"
		default:
			f.Sensor = "sim"
		}
	}
	c.geo.Enrich(&f, f.Source == "sim")

	// threat intel: known-bad inbound sources get promoted (never faked)
	if f.Dir == "in" && KnownBad(f.Src) {
		f.KnownBad = true
		if f.Type == "normal" {
			f.Type = "susp"
		}
	}

	if c.detectOn {
		c.det.Observe(f)
	}
	select {
	case c.ch <- f:
	default:
		log.Println("[collector] buffer full, dropping flow") // backpressure guard
	}
}

// ---- HTTP ingest endpoint (future eBPF agent posts here) ----

type flowBatch struct {
	Flows []Flow `json:"flows"`
}

func (c *collector) handleIngest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20)) // 4MB cap
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	var batch flowBatch
	if err := json.Unmarshal(body, &batch); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	for _, f := range batch.Flows {
		if f.ID == "" {
			f.ID = newID()
		}
		if f.TS == 0 {
			f.TS = float64(time.Now().UnixMilli()) / 1000
		}
		c.submit(f)
	}
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"ok":true,"accepted":` + itoa(len(batch.Flows)) + `}`))
}

func ipify(r *rand.Rand) string {
	return itoa(1+r.Intn(222)) + "." + itoa(r.Intn(255)) + "." + itoa(r.Intn(255)) + "." + itoa(1+r.Intn(253))
}

func newID() string {
	return strconv.FormatInt(time.Now().UnixNano(), 36)
}

func itoa(n int) string {
	return strconv.Itoa(n)
}
