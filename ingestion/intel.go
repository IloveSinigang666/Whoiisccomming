package main

// Threat-intelligence: known-attacker IP lists, keyless, refreshed daily.
// Sources (both free, no signup):
//   - FireHOL level-1  — botnets/malware/abuse nets (~2.5k CIDRs)
//   - DShield top-20   — the most aggressive attackers of the last day
// An inbound flow from a listed IP is flagged knownBad and promoted.

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

var intelClient = &http.Client{Timeout: 20 * time.Second}

type intel struct {
	mu     sync.RWMutex
	exact  map[string]bool // single IPs
	cidrs  []*net.IPNet    // ranges
	count  int
	source string
	loaded time.Time
}

var theIntel = &intel{exact: map[string]bool{}}

func KnownBad(ipStr string) bool {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return false
	}
	// LAN/private space is never "known bad" — FireHOL level-1 includes bogon
	// ranges, which would brand the user's own router/Docker host an attacker.
	// Private traffic belongs on the Devices panel, not the threat list.
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false
	}
	theIntel.mu.RLock()
	defer theIntel.mu.RUnlock()
	if theIntel.count == 0 {
		return false
	}
	if theIntel.exact[ip.String()] {
		return true
	}
	for _, n := range theIntel.cidrs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func intelStats() (int, string) {
	theIntel.mu.RLock()
	defer theIntel.mu.RUnlock()
	return theIntel.count, theIntel.source
}

func intelLoop() {
	for {
		n, src := 0, ""
		if n1, s1 := loadFireHOL(); n1 > 0 {
			n, src = n1, s1
		}
		n2, added := loadDShield()
		if n2 > 0 {
			n += n2
			if src != "" {
				src += " + "
			}
			src += "DShield top20"
			_ = added
		}
		if n > 0 {
			theIntel.mu.Lock()
			theIntel.count = n
			theIntel.source = src
			theIntel.loaded = time.Now()
			theIntel.mu.Unlock()
			log.Printf("[intel] loaded %d known-bad entries (%s)", n, src)
		} else {
			log.Printf("[intel] feeds unavailable this round — keeping previous list")
		}
		time.Sleep(12 * time.Hour)
	}
}

func fetchLines(url string) []string {
	resp, err := intelClient.Get(url)
	if err != nil {
		log.Printf("[intel] fetch %s: %v", url, err)
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Printf("[intel] fetch %s: status %d", url, resp.StatusCode)
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil
	}
	return strings.Split(string(body), "\n")
}

// loadFireHOL parses a .netset: one CIDR/IP per line, # comments.
func loadFireHOL() (int, string) {
	lines := fetchLines("https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset")
	if lines == nil {
		return 0, ""
	}
	n := 0
	theIntel.mu.Lock()
	defer theIntel.mu.Unlock()
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if strings.Contains(ln, "/") {
			if _, ipnet, err := net.ParseCIDR(ln); err == nil {
				theIntel.cidrs = append(theIntel.cidrs, ipnet)
				n++
			}
		} else if net.ParseIP(ln) != nil {
			theIntel.exact[ln] = true
			n++
		}
	}
	return n, "FireHOL level-1"
}

func fmtCIDR(ip net.IP, ones int) string {
	return fmt.Sprintf("%s/%d", ip.String(), ones)
}

// loadDShield parses block.txt: "startip endip netmask attacks" style rows.
// We add the start..end range as a CIDR when possible.
func loadDShield() (int, bool) {
	lines := fetchLines("https://www.dshield.org/block.txt")
	if lines == nil {
		return 0, false
	}
	n := 0
	theIntel.mu.Lock()
	defer theIntel.mu.Unlock()
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "Start") {
			continue
		}
		f := strings.Fields(ln)
		if len(f) < 3 {
			continue
		}
		start := net.ParseIP(f[0]).To4()
		mask := net.ParseIP(f[2]).To4()
		if start == nil || mask == nil {
			continue
		}
		ones, _ := net.IPMask(mask).Size()
		if _, ipnet, err := net.ParseCIDR(fmtCIDR(start, ones)); err == nil {
			theIntel.cidrs = append(theIntel.cidrs, ipnet)
			n++
		}
	}
	return n, true
}
