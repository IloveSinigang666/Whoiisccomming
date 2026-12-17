package main

// RFC 9092 self-published geofeeds: network operators publish a CSV mapping
// their own prefixes to lat/lon. That is the single most authoritative geo
// source that exists — it is the operator speaking about its own network —
// and it corrects the classic DB errors (registered-city vs POP location).
//
// Flow: RDAP (rdap.org redirector) for the IP → inetnum object → geofeed URL
// (a rel="geofeed" link, or a URL in the remarks description) → CSV, cached
// ≤ 7 days per RFC 9092 §9 guidance. A hit overrides DB/API coords and marks
// geoSource "geofeed" (solid arc, geoConfidence high).
//
// Everything is cache-then-queue: the first sighting of an IP enqueues the
// RDAP/CSV work; the NEXT flow from that IP carries the refined position.

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	rdapPace          = 1200 * time.Millisecond // RDAP servers are strict about rate
	rdapURLTTL        = 30 * 24 * time.Hour     // network objects are stable
	geofeedCSVMaxRead = 8 << 20                 // cap CSV downloads at 8 MB
)

type geofeedResult struct {
	lat    float64
	lon    float64
	ok     bool
	failed bool // transport error — allow a retry on next sighting
}

type geofeedRow struct {
	net *net.IPNet
	lat float64
	lon float64
}

type csvFeed struct {
	rows []geofeedRow
	at   time.Time
}

var (
	geofeedMu      sync.Mutex
	geofeedCache   = map[string]geofeedResult{} // IP -> result
	geofeedQ       []string
	geofeedPend    = map[string]bool{}
	geofeedRunning bool
	rdapURLCache   = map[string]string{} // IP -> geofeed URL ("" = none published)
	rdapAt         = map[string]time.Time{}
	geofeedCSVs    = map[string]csvFeed{} // URL -> parsed feed
	rdapClient     = &http.Client{Timeout: 8 * time.Second}
)

// geofeedLookup returns the cached refinement for an IP, enqueueing the work
// on first sight. Second return value = cache hit.
func geofeedLookup(ip string) (geofeedResult, bool) {
	if !isPublicIP(ip) {
		return geofeedResult{}, false
	}
	geofeedMu.Lock()
	r, ok := geofeedCache[ip]
	if !ok && !geofeedPend[ip] && len(geofeedQ) < 256 {
		geofeedPend[ip] = true
		geofeedQ = append(geofeedQ, ip)
		if !geofeedRunning {
			geofeedRunning = true
			go geofeedWorker()
		}
	}
	geofeedMu.Unlock()
	return r, ok
}

func geofeedWorker() {
	for {
		geofeedMu.Lock()
		if len(geofeedQ) == 0 {
			geofeedRunning = false
			geofeedMu.Unlock()
			return
		}
		ip := geofeedQ[0]
		geofeedQ = geofeedQ[1:]
		geofeedMu.Unlock()

		res := resolveGeofeed(ip)
		geofeedMu.Lock()
		if res.failed {
			delete(geofeedPend, ip) // transient — retry on next sighting
		} else {
			geofeedCache[ip] = res
			delete(geofeedPend, ip)
			if len(geofeedCache) > 50_000 {
				geofeedCache = map[string]geofeedResult{}
			}
		}
		geofeedMu.Unlock()
		time.Sleep(rdapPace)
	}
}

// resolveGeofeed: RDAP for the IP → geofeed URL → covering CSV row.
func resolveGeofeed(ipStr string) geofeedResult {
	url, fresh := rdapGeofeedURL(ipStr)
	if !fresh {
		return geofeedResult{failed: true}
	}
	if url == "" {
		return geofeedResult{} // permanent negative: operator publishes no geofeed
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return geofeedResult{}
	}
	feed, err := geofeedFor(url)
	if err != nil {
		log.Printf("[geofeed] %s: %v", url, err)
		return geofeedResult{failed: true}
	}
	for _, row := range feed.rows {
		if row.net.Contains(ip) {
			if row.lat != 0 || row.lon != 0 {
				log.Printf("[geofeed] %s -> %.4f,%.4f via %s", ipStr, row.lat, row.lon, url)
				return geofeedResult{lat: row.lat, lon: row.lon, ok: true}
			}
			break
		}
	}
	return geofeedResult{} // feed has no row for this IP
}

// rdapGeofeedURL returns the geofeed URL published for the IP's network
// object ("" = none), cached for rdapURLTTL. Second value: false = transient
// RDAP error (retry later).
func rdapGeofeedURL(ipStr string) (string, bool) {
	geofeedMu.Lock()
	if u, ok := rdapURLCache[ipStr]; ok {
		at := rdapAt[ipStr]
		geofeedMu.Unlock()
		if time.Since(at) < rdapURLTTL {
			return u, true
		}
	}
	geofeedMu.Unlock()

	body, err := fetchVia(rdapClient, "https://rdap.org/ip/"+ipStr, "application/rdap+json")
	if err != nil {
		return "", false
	}
	var doc struct {
		Remarks []struct {
			Title       string   `json:"title"`
			Description []string `json:"description"`
		} `json:"remarks"`
		Links []struct {
			Rel  string `json:"rel"`
			Href string `json:"href"`
		} `json:"links"`
	}
	url := ""
	if json.Unmarshal(body, &doc) == nil {
		// RFC 9092 §4: a rel="geofeed" link, or the URL in remarks text
		for _, l := range doc.Links {
			if l.Rel == "geofeed" && l.Href != "" {
				url = l.Href
				break
			}
		}
		if url == "" {
			for _, r := range doc.Remarks {
				for _, line := range r.Description {
					if u := geofeedURLIn(line); u != "" {
						url = u
						break
					}
				}
				if url != "" {
					break
				}
			}
		}
	}
	geofeedMu.Lock()
	rdapURLCache[ipStr] = url
	rdapAt[ipStr] = time.Now()
	if len(rdapURLCache) > 50_000 {
		rdapURLCache = map[string]string{}
		rdapAt = map[string]time.Time{}
	}
	geofeedMu.Unlock()
	return url, true
}

// geofeedURLIn extracts an RFC 9092 geofeed URL from a remarks line.
func geofeedURLIn(line string) string {
	for _, tok := range strings.Fields(line) {
		t := strings.Trim(tok, ",;<>()")
		if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
			low := strings.ToLower(t)
			if strings.Contains(low, "geofeed") || strings.HasSuffix(low, ".csv") || strings.Contains(low, ".csv") {
				return t
			}
		}
	}
	return ""
}

// geofeedFor parses (and caches ≤ 7 days) a geofeed CSV.
func geofeedFor(url string) (*csvFeed, error) {
	geofeedMu.Lock()
	f, ok := geofeedCSVs[url]
	geofeedMu.Unlock()
	if ok && time.Since(f.at) < 7*24*time.Hour {
		return &f, nil
	}
	resp, err := rdapClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, geofeedCSVMaxRead))
	if err != nil {
		return nil, err
	}
	rows, err := parseGeofeedCSV(body)
	if err != nil {
		return nil, err
	}
	f = csvFeed{rows: rows, at: time.Now()}
	geofeedMu.Lock()
	geofeedCSVs[url] = f
	geofeedMu.Unlock()
	log.Printf("[geofeed] %s: %d prefixes loaded", url, len(rows))
	return &f, nil
}

// parseGeofeedCSV parses RFC 9092 §3 format:
//
//	prefix, alpha-2, alpha-3?, country?, subdivision?, city?, postal?, latitude?, longitude?, accuracy?
//
// Lines starting with '#' are comments; rows without lat/lon are skipped.
func parseGeofeedCSV(data []byte) ([]geofeedRow, error) {
	rd := csv.NewReader(strings.NewReader(string(data)))
	rd.FieldsPerRecord = -1
	records, err := rd.ReadAll()
	if err != nil && len(records) == 0 {
		return nil, err
	}
	var rows []geofeedRow
	for _, fields := range records {
		if len(fields) == 0 || strings.HasPrefix(strings.TrimSpace(fields[0]), "#") {
			continue
		}
		if len(fields) < 9 {
			continue
		}
		_, ipnet, err := net.ParseCIDR(strings.TrimSpace(fields[0]))
		if err != nil || ipnet == nil {
			continue
		}
		lat := parseFloatSafe(fields[7])
		lon := parseFloatSafe(fields[8])
		rows = append(rows, geofeedRow{net: ipnet, lat: lat, lon: lon})
	}
	return rows, nil
}

func parseFloatSafe(s string) float64 {
	var v float64
	fmt.Sscanf(strings.TrimSpace(s), "%g", &v)
	return v
}

// refineGeoSource upgrades an approximate or missing position from
// authoritative sources: operator geofeed (RFC 9092) first, then a Google
// 1e100.net PTR POP code. Only flagged/approximate positions are refined —
// consensus "high" city coords are never second-guessed.
func refineGeoSource(f *Flow) {
	if f.GeoConfidence == geoHigh {
		return
	}
	if f.Lat != 0 || f.Lon != 0 {
		// city coords exist — only refine when providers disagreed (low)
		if f.GeoConfidence != geoLow {
			return
		}
	}
	// 1) operator-published geofeed
	if r, hit := geofeedLookup(f.Src); hit && r.ok {
		f.Lat, f.Lon = r.lat, r.lon
		f.GeoConfidence = geoHigh
		f.GeoSource = "geofeed"
		return
	}
	// 2) Google edge POP via reverse DNS (1e100.net)
	if code, hit := rdnsPopLookup(f.Src); hit {
		if c, ok := iataCoords[code]; ok {
			f.Lat, f.Lon = c[0], c[1]
			f.GeoConfidence = geoHigh
			f.GeoSource = "rdns-pop"
			return
		}
	}
}
