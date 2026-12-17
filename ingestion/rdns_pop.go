package main

// Google's edge POPs announce themselves in reverse DNS as
//
//	<IATA><nn>s<nn>-in-f<n>.1e100.net      e.g. lga25s80-in-f14.1e100.net
//
// The leading three-letter code names the airport near the POP that actually
// serves the connection. PTR → IATA → coordinates from the embedded table
// gives the real endpoint position (geoSource "rdns-pop", solid arc) — this
// is measured truth about where the service terminates, not a registration
// record.
//
// Cache-then-queue like the geofeed path: first sighting enqueues the PTR
// lookup; later sightings carry the refined position.

import (
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
)

const rdnsPace = 300 * time.Millisecond // DNS is cheap, but stay polite

type ptrEntry struct {
	names []string
	at    time.Time
}

var (
	pMu        sync.Mutex
	ptrCache   = map[string]ptrEntry{} // IP -> PTR names
	ptrQ       []string
	ptrPend    = map[string]bool{}
	ptrRunning bool
)

// iataCoords: airport codes Google edge POPs commonly announce. Real-world
// coordinates (public knowledge), degrees.
var iataCoords = map[string][2]float64{
	// North America
	"ATL": {33.6407, -84.4277}, "AUS": {30.1975, -97.6664}, "BNA": {36.1245, -86.6782},
	"BOS": {42.3656, -71.0096}, "BUF": {42.9405, -78.7322}, "CLT": {35.2140, -80.9431},
	"CMH": {39.9980, -82.8919}, "DAL": {32.8471, -96.8518}, "DEN": {39.8561, -104.6737},
	"DFW": {32.8998, -97.0403}, "DTW": {42.2162, -83.3554}, "EWR": {40.6895, -74.1745},
	"HIO": {45.5227, -122.9417}, "HNL": {21.3187, -157.9224}, "IAD": {38.9531, -77.4565},
	"IAH": {29.9902, -95.3368}, "IND": {39.7173, -86.2944}, "JFK": {40.6413, -73.7781},
	"LAX": {33.9416, -118.4085}, "LGA": {40.7772, -73.8726}, "MCI": {39.2976, -94.7139}, "MEM": {35.0424, -89.9767},
	"MFE": {26.1758, -98.2386}, "MIA": {25.7959, -80.2870}, "MKE": {42.9472, -87.8966},
	"MSP": {44.8848, -93.2223}, "MSY": {29.9934, -90.2580}, "OMA": {41.3020, -95.8939},
	"ORD": {41.9742, -87.9073}, "PDX": {45.5895, -122.5963}, "PHL": {39.8744, -75.2424},
	"PHX": {33.4342, -112.0116}, "PIT": {40.4915, -80.2329}, "RDU": {35.8776, -78.7875},
	"RNO": {39.4991, -119.7681}, "SAN": {32.7338, -117.1933}, "SAT": {29.5337, -98.4698},
	"SEA": {47.4502, -122.3088}, "SFO": {37.6213, -122.3790}, "SJC": {37.3639, -121.9289},
	"SLC": {40.7899, -111.9791}, "SMF": {38.6951, -121.5908}, "STL": {38.7487, -90.3700},
	"TPA": {27.9755, -82.5332}, "TUL": {36.1984, -95.8889}, "YOW": {45.3225, -75.6692},
	"YUL": {45.4706, -73.7408}, "YVR": {49.1967, -123.1815}, "YYC": {51.1315, -114.0106},
	"YYZ": {43.6777, -79.6248},
	// South America
	"BOG": {4.7016, -74.1469}, "GIG": {-22.8100, -43.2506}, "GRU": {-23.4356, -46.4731},
	"LIM": {-12.0219, -77.1143}, "MEX": {19.4363, -99.0721}, "SCL": {-33.3930, -70.7858},
	"SJP": {-20.8173, -49.4078}, "VCP": {-23.0074, -47.1345},
	// Europe
	"AMS": {52.3105, 4.7683}, "ARN": {59.6519, 17.9186}, "BCN": {41.2974, 2.0833},
	"BIO": {43.3011, -2.9106}, "BUD": {47.4369, 19.2556}, "CDG": {49.0097, 2.5479},
	"CPT": {50.9006, 4.4844}, "CPH": {55.6180, 12.6560}, "DUB": {53.4213, -6.2701},
	"FCO": {41.8003, 12.2389}, "HEL": {60.3172, 24.9633}, "HAM": {53.6304, 9.9882},
	"LHR": {51.4700, -0.4543}, "LIS": {38.7756, -9.1354}, "MAD": {40.4936, -3.5668},
	"MXP": {45.6306, 8.7281}, "NCE": {43.6584, 7.2159}, "PRG": {50.1008, 14.2600},
	"VIE": {48.1103, 16.5697}, "WAW": {52.1657, 20.9671}, "ZRH": {47.4647, 8.5492},
	// Middle East / Africa
	"CAI": {30.1219, 31.4056}, "DOH": {25.2731, 51.6081}, "DXB": {25.2532, 55.3657},
	"IST": {41.2753, 28.7519}, "JNB": {-26.1367, 28.2411}, "MRS": {43.4393, 5.2214},
	"RUH": {24.9576, 46.6988}, "TLV": {32.0055, 34.8854},
	// Asia
	"BLR": {13.1986, 77.7066}, "BKK": {13.6900, 100.7501}, "BOM": {19.0896, 72.8656},
	"CEB": {10.3075, 123.9790}, "CGK": {-6.1256, 106.6558}, "DEL": {28.5562, 77.1000},
	"HKG": {22.3080, 113.9185}, "HND": {35.5494, 139.7798}, "HYD": {17.2403, 78.4294},
	"ICN": {37.4602, 126.4407}, "KIX": {34.4347, 135.2440}, "KUL": {2.7456, 101.7099},
	"MNL": {14.5086, 121.0194}, "MAA": {12.9941, 80.1709}, "NRT": {35.7720, 140.3929},
	"PEN": {5.2971, 100.2769}, "PVG": {31.1443, 121.8083}, "SGN": {10.8189, 106.6519},
	"SIN": {1.3644, 103.9915}, "TPE": {25.0777, 121.2328},
	// Oceania
	"AKL": {-37.0082, 174.7850}, "BNE": {-27.3842, 153.1175}, "MEL": {-37.6690, 144.8410},
	"PER": {-31.9403, 115.9669}, "SYD": {-33.9399, 151.1753},
}

var iataRe = regexp.MustCompile(`^([a-z]{3})\d+s\d+-in-`)

// parseIATAFromPtr extracts the airport code from a Google 1e100.net PTR
// name ("lga25s80-in-f14.1e100.net" → "LGA"). Non-Google names → false.
func parseIATAFromPtr(ptr string) (string, bool) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ptr), "."))
	if !strings.HasSuffix(host, ".1e100.net") {
		return "", false
	}
	labels := strings.Split(host, ".")
	m := iataRe.FindStringSubmatch(labels[0])
	if m == nil {
		return "", false
	}
	return strings.ToUpper(m[1]), true
}

// rdnsPopLookup returns the IATA code of the Google POP serving the IP
// (cache hit only). Second value = cache hit.
func rdnsPopLookup(ip string) (string, bool) {
	if !isPublicIP(ip) {
		return "", false
	}
	pMu.Lock()
	e, ok := ptrCache[ip]
	if !ok && !ptrPend[ip] && len(ptrQ) < 256 {
		ptrPend[ip] = true
		ptrQ = append(ptrQ, ip)
		if !ptrRunning {
			ptrRunning = true
			go ptrWorker()
		}
	}
	pMu.Unlock()
	if !ok {
		return "", false
	}
	if time.Since(e.at) > 24*time.Hour {
		return "", false // stale; requeued elsewhere on next flow
	}
	for _, n := range e.names {
		if code, ok := parseIATAFromPtr(n); ok {
			return code, true
		}
	}
	return "", false
}

func ptrWorker() {
	for {
		pMu.Lock()
		if len(ptrQ) == 0 {
			ptrRunning = false
			pMu.Unlock()
			return
		}
		ip := ptrQ[0]
		ptrQ = ptrQ[1:]
		pMu.Unlock()

		names, err := net.LookupAddr(ip)
		pMu.Lock()
		if err == nil {
			ptrCache[ip] = ptrEntry{names: names, at: time.Now()}
			if len(ptrCache) > 50_000 {
				ptrCache = map[string]ptrEntry{}
			}
		}
		delete(ptrPend, ip)
		pMu.Unlock()
		time.Sleep(rdnsPace)
	}
}
