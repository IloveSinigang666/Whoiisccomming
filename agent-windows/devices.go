package main

import (
	"fmt"
	"log"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// devicesLoop discovers REAL LAN devices: an ICMP sweep of the /24 populates
// the Windows ARP cache; parsing it yields IP + MAC pairs. Vendor comes from
// the MAC OUI prefix. Reported to the API every 60s.
func devicesLoop(cfg config, hostIP, subnet string) {
	base := strings.TrimSuffix(subnet, "0/24")
	for {
		sweep(base)
		devs := readArp()
		if len(devs) > 0 {
			if postJSON(httpClient, cfg.apiURL+"/api/devices/report", map[string]any{"devices": devs}) {
				log.Printf("[devices] reported %d LAN devices", len(devs))
			}
		}
		time.Sleep(60 * time.Second)
	}
}

// sweep pings every address in the /24 (64 workers) so the ARP cache fills.
func sweep(base string) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 64)
	for i := 1; i < 255; i++ {
		ip := fmt.Sprintf("%s%d", base, i)
		if ip == hostIPFilter() {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(ip string) {
			defer wg.Done()
			defer func() { <-sem }()
			cmd := exec.Command("ping", "-4", "-n", "1", "-w", "250", ip)
			_ = cmd.Run() // exit code irrelevant; ARP cache is what matters
		}(ip)
	}
	wg.Wait()
	time.Sleep(1200 * time.Millisecond) // let ARP replies settle
}

var hostIPCache = ""

func hostIPFilter() string { return hostIPCache }

// readArp parses `arp -a` output: internet-address entries with MACs.
func readArp() []map[string]any {
	out, err := exec.Command("arp", "-a").Output()
	if err != nil {
		return nil
	}
	var devs []map[string]any
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "dynamic") && !strings.Contains(line, "static") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := net.ParseIP(fields[0])
		mac := normalizeMac(fields[1])
		if ip == nil || mac == "" || isMulticastMac(mac) {
			continue
		}
		devs = append(devs, map[string]any{
			"ip":     fields[0],
			"mac":    mac,
			"vendor": vendorOf(mac),
		})
	}
	return devs
}

func normalizeMac(s string) string {
	s = strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(s, "-", ":"), ".", ":"))
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return ""
	}
	return strings.Join(parts, ":")
}

func isMulticastMac(mac string) bool {
	if len(mac) < 2 {
		return true
	}
	// first byte odd = multicast (e.g. broadcast ff:ff:ff:ff:ff:ff, mDNS 01:00:5e:…)
	switch mac[1] {
	case '1', '3', '5', '7', '9', 'B', 'D', 'F':
		return true
	}
	return false
}

// vendorOf resolves the OUI (first 3 MAC bytes) against a small table of the
// most common home/office device manufacturers.
func vendorOf(mac string) string {
	if len(mac) < 8 {
		return ""
	}
	oui := mac[0:8]
	return ouiTable[oui]
}
