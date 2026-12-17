package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

// countryCoords maps ISO country codes to representative lat/lon so the
// dashboard can draw arcs from a Country-level GeoLite2 DB (no city data).
var countryCoords = map[string][2]float64{
	"US": {37.09, -95.71}, "CN": {35.86, 104.19}, "JP": {36.20, 138.25},
	"RU": {61.52, 105.31}, "DE": {51.16, 10.45}, "SG": {1.35, 103.81},
	"AU": {-25.27, 133.77}, "GB": {55.37, -3.43}, "KR": {35.90, 127.76},
	"IN": {20.59, 78.96}, "BR": {-14.23, -51.92}, "VN": {14.05, 108.27},
	"NL": {52.13, 5.29}, "CA": {56.13, -106.34},
}

type geoEnricher struct {
	mu   sync.RWMutex
	path string
	db   *maxminddb.Reader
}

func newGeoEnricher(path string) *geoEnricher {
	g := &geoEnricher{path: path}
	g.open()
	return g
}

func (g *geoEnricher) open() {
	// candidate order: explicit GEO_DB path, then any DB-IP City Lite dump
	// in ./data (newest first), then a legacy GeoLite2-Country file.
	var candidates []string
	if g.path != "" {
		candidates = append(candidates, g.path)
	}
	if m, _ := filepath.Glob("./data/dbip-city-lite-*.mmdb"); len(m) > 0 {
		sort.Sort(sort.Reverse(sort.StringSlice(m)))
		candidates = append(candidates, m...)
	}
	candidates = append(candidates, "./data/GeoLite2-Country.mmdb")
	for _, p := range candidates {
		db, err := maxminddb.Open(p)
		if err != nil {
			continue
		}
		g.mu.Lock()
		g.db = db
		g.mu.Unlock()
		log.Printf("[geo] loaded %s", p)
		return
	}
	log.Printf("[geo] no mmdb DB found (tried %v) — falling back to keyless APIs", candidates)
}

type countryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

// cityRecord is the DB-IP City Lite / GeoLite2-City mmdb schema (mmdb is
// schema-agnostic; missing fields simply decode to zero values).
type cityRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	City struct {
		Names struct {
			En string `maxminddb:"en"`
		} `maxminddb:"names"`
	} `maxminddb:"city"`
	Location struct {
		Latitude  float64 `maxminddb:"latitude"`
		Longitude float64 `maxminddb:"longitude"`
	} `maxminddb:"location"`
}

// geoConfidence levels pushed to the dashboard:
//
//	high — mmdb city coords AND a second provider agree on the country
//	med  — city coords from a single provider (or country centroid)
//	low  — the two providers disagree; the position is approximate at best
const (
	geoHigh = "high"
	geoMed  = "med"
	geoLow  = "low"
)

// Enrich fills flow country + coords.
// Priority: City mmdb (local) → ip-api.com (keyless, cached) → XX.
// Private/LAN IPs are never geo-faked (they belong on the Devices panel).
// Consensus: when both the local mmdb and a keyless provider answered,
// their countries are compared and the flow's geoConfidence set accordingly.
func (g *geoEnricher) Enrich(f *Flow, demoFallback bool) {
	g.mu.RLock()
	db := g.db
	g.mu.RUnlock()

	if db != nil {
		var rec cityRecord
		if err := db.Lookup(net.ParseIP(f.Src), &rec); err == nil && rec.Country.ISOCode != "" {
			f.SrcCountry = rec.Country.ISOCode
			if rec.Location.Latitude != 0 || rec.Location.Longitude != 0 {
				// city-level coords — use them AS-IS, no jitter (real data only)
				f.Lat = rec.Location.Latitude
				f.Lon = rec.Location.Longitude
				f.GeoConfidence = geoMed
			} else if c, ok := countryCoords[f.SrcCountry]; ok {
				f.Lat = c[0] + (randFloat()-0.5)*8
				f.Lon = c[1] + (randFloat()-0.5)*8
				f.GeoConfidence = geoMed
			}
			// consensus vs the keyless provider (cached 24h; queues a lookup
			// on first sight, so the NEXT flow from this IP carries the verdict)
			if r, resolved := resolveGeo(f.Src); resolved && r.ok {
				f.Isp, f.As = r.isp, r.as
				if r.country == rec.Country.ISOCode {
					f.GeoConfidence = geoHigh
				} else {
					f.GeoConfidence = geoLow // providers disagree — approximate
				}
			}
			// operator geofeed / Google POP refinement for approximate coords
			refineGeoSource(f)
			return
		}
	}

	// sim flows keep their random demo country
	if f.Source == "sim" {
		if c, ok := countryCoords[f.SrcCountry]; ok {
			f.Lat = c[0] + (randFloat()-0.5)*8
			f.Lon = c[1] + (randFloat()-0.5)*8
		}
		return
	}

	// real flow: resolve via cache / keyless batch API / private detection
	if r, resolved := resolveGeo(f.Src); resolved && r.ok {
		f.SrcCountry = r.country
		f.Lat = r.lat
		f.Lon = r.lon
		f.Isp = r.isp
		f.As = r.as
		f.GeoConfidence = geoMed // single provider, no consensus available
		refineGeoSource(f)
	} else {
		f.SrcCountry = "XX"
	}
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// ---- keyless batch geo resolution (ip-api.com, free tier) ----
// Batch endpoint: 15 req/min, up to 100 IPs per request. Cached 24h.

type geoResult struct {
	country string
	lat     float64
	lon     float64
	isp     string
	as      string
	ok      bool
	failed  bool // both providers errored — transient, should retry later
}

var (
	geoMu      sync.Mutex
	geoCache   = map[string]geoResult{}
	geoPending = map[string]bool{}
	geoQueue   []string
	lastBatch  time.Time
	geoClient  = &http.Client{Timeout: 6 * time.Second}
)

func isPublicIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	return !(ip4.IsPrivate() || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() ||
		ip4.IsUnspecified() || ip4.IsMulticast())
}

// resolveGeo returns cached geo, or queues the IP for the next batch lookup.
// First sight of an IP misses (flow shows XX, no fake arc); the next flow
// from the same IP carries real coordinates.
func resolveGeo(ipStr string) (geoResult, bool) {
	if !isPublicIP(ipStr) {
		return geoResult{country: "XX"}, false
	}

	geoMu.Lock()
	if r, ok := geoCache[ipStr]; ok {
		geoMu.Unlock()
		return r, true
	}
	if geoPending[ipStr] {
		geoMu.Unlock()
		return geoResult{}, false
	}
	geoPending[ipStr] = true
	geoQueue = append(geoQueue, ipStr)
	needFlush := !flushRunning
	if needFlush {
		flushRunning = true
	}
	geoMu.Unlock()

	if needFlush {
		go flushGeoQueue()
	}
	return geoResult{}, false
}

var flushRunning bool

func flushGeoQueue() {
	defer func() {
		geoMu.Lock()
		if len(geoQueue) > 0 {
			go flushGeoQueue()
		} else {
			flushRunning = false
		}
		geoMu.Unlock()
	}()

	// small wait so a burst of IPs lands together
	time.Sleep(800 * time.Millisecond)

	// per-IP lookups, paced under ip-api's 45 req/min free limit
	for {
		geoMu.Lock()
		if len(geoQueue) == 0 {
			geoMu.Unlock()
			return
		}
		if !lastBatch.IsZero() && time.Since(lastBatch) < 1400*time.Millisecond {
			geoMu.Unlock()
			time.Sleep(200 * time.Millisecond)
			continue
		}
		ip := geoQueue[0]
		geoQueue = geoQueue[1:]
		lastBatch = time.Now()
		geoMu.Unlock()

		res := lookupSingle(ip)
		geoMu.Lock()
		if res.failed {
			// transient network failure on both providers — allow a retry
			// on the IP's next sighting instead of caching a false negative
			delete(geoPending, ip)
		} else {
			geoCache[ip] = res // cache negatives too — never re-ask, never fake
			delete(geoPending, ip)
		}
		if len(geoCache) > 50_000 {
			geoCache = map[string]geoResult{}
		}
		geoMu.Unlock()

		if res.ok {
			log.Printf("[geo] %s -> %s (%.2f, %.2f)", ip, res.country, res.lat, res.lon)
		}
	}
}

// lookupSingle tries two keyless providers per IP.
func lookupSingle(ip string) geoResult {
	// 1) ip-api.com single (http, 45/min) — isp/as included for network-owner intel
	body, err := fetchURL("http://ip-api.com/json/" + ip + "?fields=status,country,lat,lon,isp,as")
	if err == nil {
		var r struct {
			Status  string  `json:"status"`
			Country string  `json:"country"`
			Lat     float64 `json:"lat"`
			Lon     float64 `json:"lon"`
			Isp     string  `json:"isp"`
			As      string  `json:"as"`
		}
		if json.Unmarshal(body, &r) == nil && r.Status == "success" && r.Country != "" {
			return geoResult{country: r.Country, lat: r.Lat, lon: r.Lon, isp: r.Isp, as: r.As, ok: true}
		}
	}
	// 2) ipwho.is fallback (https, keyless)
	body, err = fetchURL("https://ipwho.is/" + ip)
	if err == nil {
		var r struct {
			Success     bool    `json:"success"`
			CountryCode string  `json:"country_code"`
			Latitude    float64 `json:"latitude"`
			Longitude   float64 `json:"longitude"`
			Connection  struct {
				Isp    string `json:"isp"`
				Org    string `json:"org"`
				Asn    int    `json:"asn"`
				Domain string `json:"domain"`
			} `json:"connection"`
		}
		if json.Unmarshal(body, &r) == nil && r.Success && r.CountryCode != "" {
			isp := r.Connection.Isp
			if isp == "" {
				isp = r.Connection.Org
			}
			as := ""
			if r.Connection.Asn > 0 {
				as = fmt.Sprintf("AS%d %s", r.Connection.Asn, r.Connection.Org)
			}
			return geoResult{country: r.CountryCode, lat: r.Latitude, lon: r.Longitude, isp: isp, as: as, ok: true}
		}
	}
	return geoResult{country: "XX", ok: false, failed: true}
}

func fetchURL(url string) ([]byte, error) {
	resp, err := geoClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8192))
}

// fetchVia fetches a URL with a specific client (redirects followed) and
// Accept header, capped at 8 MB.
func fetchVia(c *http.Client, url, accept string) ([]byte, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
}
