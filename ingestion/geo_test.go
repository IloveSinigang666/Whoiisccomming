package main

import (
	"net"
	"testing"
)

// TestDBIPCityLite opens the real DB-IP City Lite mmdb (if present) and checks
// that the DB-IP schema decodes through our cityRecord struct: country ISO
// code, city name and approx. lat/lon. Skipped when the file hasn't been
// downloaded (monthly free dump, CC-BY 4.0).
func TestDBIPCityLite(t *testing.T) {
	g := newGeoEnricher("../data/dbip-city-lite-2026-11.mmdb")
	g.mu.RLock()
	db := g.db
	g.mu.RUnlock()
	if db == nil {
		t.Skip("DB-IP City Lite mmdb not present — download to ../data/ first")
	}

	for _, tc := range []struct {
		ip      string
		country string // expected ISO code (well-known anycast/infra IPs)
	}{
		{"8.8.8.8", "US"},     // Google DNS (anycast; registration US)
		{"1.1.1.1", "AU"},     // APNIC / Cloudflare — registered AU (Brisbane)
		{"81.2.69.160", "GB"}, // classic MaxMind test address (London)
	} {
		var rec cityRecord
		if err := db.Lookup(testIP(tc.ip), &rec); err != nil {
			t.Errorf("%s lookup error: %v", tc.ip, err)
			continue
		}
		if rec.Country.ISOCode != tc.country {
			t.Errorf("%s: got country %q, want %q", tc.ip, rec.Country.ISOCode, tc.country)
		}
		if rec.Location.Latitude == 0 && rec.Location.Longitude == 0 {
			t.Errorf("%s: no city coords decoded (schema mismatch?)", tc.ip)
		}
		t.Logf("%s -> %s %s (%.4f, %.4f)", tc.ip, rec.Country.ISOCode, rec.City.Names.En,
			rec.Location.Latitude, rec.Location.Longitude)
	}
}

// testIP avoids importing net twice in the table above.
func testIP(s string) net.IP { return net.ParseIP(s) }
