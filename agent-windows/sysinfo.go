package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/mem"
)

// systemLoop reports the host's REAL CPU and memory usage to the API every 3s.
func systemLoop(cfg config) {
	hostname, _ := os.Hostname()
	first, err := cpu.Percent(500*time.Millisecond, false)
	if err != nil {
		log.Printf("[system] cpu: %v", err)
	}
	_ = first
	for {
		cpuPct, err := cpu.Percent(0, false) // delta since last call
		if err != nil {
			time.Sleep(3 * time.Second)
			continue
		}
		vm, err := mem.VirtualMemory()
		if err != nil {
			time.Sleep(3 * time.Second)
			continue
		}
		body := map[string]any{
			"hostname":   hostname,
			"cpuPercent": firstOr(cpuPct),
			"memPercent": vm.UsedPercent,
			"memTotalGb": float64(vm.Total) / 1024 / 1024 / 1024,
		}
		if !postJSON(httpClient, cfg.apiURL+"/api/system/report", body) {
			log.Printf("[system] report failed (API down?)")
		}
		time.Sleep(3 * time.Second)
	}
}

func firstOr(pct []float64) float64 {
	if len(pct) > 0 {
		return pct[0]
	}
	return 0
}

func detectWanIP() string {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("https://api.ipify.org?format=json")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var d struct { IP string `json:"ip"` }
	json.NewDecoder(resp.Body).Decode(&d)
	return d.IP
}