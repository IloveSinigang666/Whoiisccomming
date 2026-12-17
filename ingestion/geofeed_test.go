package main

import (
	"net"
	"testing"
	"time"
)

// RFC 9092 §3 format: prefix, alpha-2, alpha-3?, country?, subdivision?,
// city?, postal?, latitude?, longitude?, accuracy?
func TestParseGeofeedCSV(t *testing.T) {
	data := `# RFC 9092 geofeed — comments and empty lines must be skipped
#
203.0.113.0/24,US,USA,United States,California,Mountain View,94043,37.4056,-122.0775,50
198.51.100.0/24,AU,AUS,Australia,Queensland,Brisbane,4000,-27.4698,153.0251,100
# row without coords — skipped
198.51.100.0/24,AU,AUS,Australia
`
	rows, err := parseGeofeedCSV([]byte(data))
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}

	ip1 := net.ParseIP("203.0.113.55")
	if !rows[0].net.Contains(ip1) {
		t.Fatal("203.0.113.0/24 should contain 203.0.113.55")
	}
	if rows[0].lat != 37.4056 || rows[0].lon != -122.0775 {
		t.Fatalf("row1 coords: %v,%v", rows[0].lat, rows[0].lon)
	}

	// a prefix that does NOT cover the IP must not match
	if rows[1].net.Contains(ip1) {
		t.Fatal("198.51.100.0/24 must not contain 203.0.113.55")
	}
}

func TestParseIATAFromPtr(t *testing.T) {
	for _, tc := range []struct {
		ptr  string
		want string
		ok   bool
	}{
		{"lga25s80-in-f14.1e100.net.", "LGA", true}, // classic IPv4 form
		{"sfo03s01-in-f14.1e100.net", "SFO", true},  // two-digit s-block
		{"syd12s21-in-f176.1e100.net", "SYD", true}, // southern POP
		{"lga25s80-in-x14.1e100.net", "LGA", true},  // IPv6 form
		{"mail.example.com", "", false},             // not Google
		{"ghs.google.com", "", false},               // Google but no POP code
		{"abc-in-f14.1e100.net", "", false},         // malformed host label
		{"", "", false},
	} {
		code, ok := parseIATAFromPtr(tc.ptr)
		if ok != tc.ok || code != tc.want {
			t.Errorf("%q: got (%q,%v), want (%q,%v)", tc.ptr, code, ok, tc.want, tc.ok)
		}
	}

	// a known POP code must resolve to real coordinates
	if c, ok := iataCoords["LGA"]; !ok || c[0] == 0 || c[1] == 0 {
		t.Fatal("LGA missing from iataCoords")
	}
}

// geofeedLookup must be a pure cache-then-queue read: it never blocks on the
// network and enqueues at most one pending lookup per IP.
func TestGeofeedLookupNonBlocking(t *testing.T) {
	ip := "203.0.113.7"
	geofeedMu.Lock()
	delete(geofeedCache, ip)
	delete(geofeedPend, ip)
	geofeedMu.Unlock()

	if _, hit := geofeedLookup(ip); hit {
		t.Fatal("first lookup must miss")
	}
	geofeedMu.Lock()
	pending := geofeedPend[ip]
	geofeedMu.Unlock()
	if !pending {
		t.Fatal("first lookup must enqueue the IP")
	}

	// seed a result; the next lookup must return it without blocking
	geofeedMu.Lock()
	geofeedCache[ip] = geofeedResult{lat: 1.5, lon: 2.5, ok: true}
	geofeedMu.Unlock()
	r, hit := geofeedLookup(ip)
	if !hit || !r.ok || r.lat != 1.5 || r.lon != 2.5 {
		t.Fatalf("cache hit failed: %+v %v", r, hit)
	}

	geofeedMu.Lock()
	delete(geofeedCache, ip)
	delete(geofeedPend, ip)
	geofeedMu.Unlock()
}

func TestRDNSPopLookupNonBlocking(t *testing.T) {
	ip := "203.0.113.99"
	pMu.Lock()
	delete(ptrCache, ip)
	delete(ptrPend, ip)
	pMu.Unlock()

	if _, hit := rdnsPopLookup(ip); hit {
		t.Fatal("first lookup must miss")
	}
	pMu.Lock()
	pending := ptrPend[ip]
	pMu.Unlock()
	if !pending {
		t.Fatal("first lookup must enqueue the IP")
	}

	pMu.Lock()
	ptrCache[ip] = ptrEntry{names: []string{"lga25s80-in-f14.1e100.net."}, at: time.Now()}
	pMu.Unlock()
	code, hit := rdnsPopLookup(ip)
	if !hit || code != "LGA" {
		t.Fatalf("cache hit failed: %q %v", code, hit)
	}

	pMu.Lock()
	delete(ptrCache, ip)
	delete(ptrPend, ip)
	pMu.Unlock()
}
