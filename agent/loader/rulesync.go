package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/cilium/ebpf"
)

// ---- API /api/firewall JSON shape ----

type fwRule struct {
	IP     string `json:"ip"`
	Action string `json:"action"`
}

type fwSnapshot struct {
	Rules      []fwRule `json:"rules"`
	Quarantine bool     `json:"quarantine"`
}

// lpmKey mirrors C struct block_key: prefixlen (host order) + addr (network).
// Total 8 bytes, no padding.
func lpmKey(prefixLen int, ip net.IP) [8]byte {
	var k [8]byte
	binary.NativeEndian.PutUint32(k[0:4], uint32(prefixLen))
	copy(k[4:8], ip.To4())
	return k
}

// desiredBlocks converts API rules to map[ip-string]prefixLen.
// blocked → /32, blocked24 → /24. ratelimit/allowed are not kernel-enforced.
func desiredBlocks(rules []fwRule) map[string]int {
	want := make(map[string]int)
	for _, r := range rules {
		switch r.Action {
		case "blocked":
			if ip := net.ParseIP(r.IP); ip != nil && ip.To4() != nil {
				want[ip.String()] = 32
			}
		case "blocked24":
			if ip := net.ParseIP(r.IP); ip != nil && ip.To4() != nil {
				// normalize to the /24 network address
				b := ip.To4()
				norm := net.IPv4(b[0], b[1], b[2], 0)
				want[norm.String()+"/24"] = 24
			}
		}
	}
	return want
}

// currentBlocks reads the LPM map contents into map[keyBytes]prefixLen.
func currentBlocks(m *ebpf.Map) (map[[8]byte]int, error) {
	cur := make(map[[8]byte]int)
	it := m.Iterate()
	var key [8]byte
	var val uint8
	for it.Next(&key, &val) {
		cur[key] = int(binary.NativeEndian.Uint32(key[0:4]))
	}
	return cur, it.Err()
}

// syncOnce fetches rules AND the quarantine flag and converges kernel state.
func syncOnce(client *http.Client, m *ebpf.Map, qm *ebpf.Map, url string) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("firewall fetch status %d", resp.StatusCode)
	}

	var snap fwSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		return err
	}

	want := desiredBlocks(snap.Rules)

	cur, err := currentBlocks(m)
	if err != nil {
		return err
	}

	// index want by key bytes for diffing
	wantKeys := make(map[[8]byte]int)
	for ipStr, plen := range want {
		ipPart := ipStr
		if plen == 24 {
			ipPart = ipStr[:len(ipStr)-3] // strip "/24"
		}
		ip := net.ParseIP(ipPart)
		if ip == nil {
			continue
		}
		wantKeys[lpmKey(plen, ip)] = plen
	}

	changed := 0
	// remove rules no longer desired
	for k := range cur {
		if _, keep := wantKeys[k]; !keep {
			if err := m.Delete(k); err == nil {
				changed++
				log.Printf("[fw-sync] unblocked %s/%d", net.IP(k[4:8]), int(binary.NativeEndian.Uint32(k[0:4])))
			}
		}
	}
	// add new rules
	for k, plen := range wantKeys {
		if _, exists := cur[k]; !exists {
			if err := m.Put(k, uint8(1)); err == nil {
				changed++
				log.Printf("[fw-sync] BLOCKED %s/%d (kernel XDP drop)", net.IP(k[4:8]), plen)
			}
		}
	}
	if changed > 0 {
		log.Printf("[fw-sync] kernel blocklist updated (%d changes)", changed)
	}

	// quarantine flag → kernel
	var qzero uint32
	wantQ := uint8(0)
	if snap.Quarantine {
		wantQ = 1
	}
	var curQ uint8
	if err := qm.Lookup(uint32(0), &curQ); err != nil {
		curQ = 0
	}
	if curQ != wantQ {
		if err := qm.Put(uint32(0), wantQ); err == nil {
			if wantQ == 1 {
				log.Println("[fw-sync] ⛔ QUARANTINE ON — dropping new inbound connections kernel-side")
			} else {
				log.Println("[fw-sync] quarantine lifted")
			}
		}
	}
	_ = qzero
	return nil
}

// runRuleSync polls the API firewall until ctx is cancelled.
func runRuleSync(ctx context.Context, m *ebpf.Map, qm *ebpf.Map, url string, every time.Duration) {
	client := &http.Client{Timeout: 5 * time.Second}
	log.Printf("[fw-sync] polling %s every %s", url, every)
	ticker := time.NewTicker(every)
	defer ticker.Stop()

	// immediate first sync
	if err := syncOnce(client, m, qm, url); err != nil {
		log.Printf("[fw-sync] initial sync: %v", err)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := syncOnce(client, m, qm, url); err != nil {
				log.Printf("[fw-sync] %v", err)
			}
		}
	}
}
