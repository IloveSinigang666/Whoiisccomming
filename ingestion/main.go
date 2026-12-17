package main

import (
	"log"
	"net/http"
	"strings"
	"time"
)

func boolJSON(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func main() {
	cfg := cfgFromEnv()
	geo := newGeoEnricher(cfg.GeoDBPath)

	var det *detector
	threats := make(chan Threat, 256)
	if envOr("DETECT", "1") == "1" {
		dc := detectCfgFromEnv()
		det = newDetector(dc, threats)
		fc := floodCfgFromEnv()
		det.enableFlood(fc, nil)
		log.Printf("[detect] engine on: scan>=%d ports connflood>=%d vol>=%dKB window=%ds",
			dc.ScanPorts, dc.ConnFlood, dc.VolumeSusp/1024, int(dc.WindowDur.Seconds()))
		log.Printf("[detect] flood adjudicator: pps>=%d srcMin>=%d pktMax<=%dB share<=%.2f floor>=%dkbps cooldown=%ds",
			fc.PPSMin, fc.SrcMin, fc.PktAvgMax, fc.ShareMax, fc.MinKBps, int(fc.Cooldown.Seconds()))
	}

	// alerting (Phase 6)
	var al *alerter
	ac := alertCfgFromEnv()
	if channels := ac.enabled(); len(channels) > 0 {
		al = newAlerter(ac)
		log.Printf("[alert] enabled channels: %s (min severity: %s)", strings.Join(channels, ", "), ac.MinSev)
	}

	col := newCollector(8192, geo, det)
	wr := newWriter(cfg, col.ch, threats, al)
	if det != nil {
		// hour-of-day baseline for the flood adjudicator (redis-backed,
		// degrades silently to "no baseline" until redis is up)
		det.setBaseline(newRedisBaseline(wr))
	}

	go wr.connectRedis()
	go wr.run() // run() triggers connectDB in background until TimescaleDB is up
	go intelLoop()
	// R15 daily email report (only when SMTP configured)
	if al != nil && al.cfg.SMTPHost != "" {
		go func() {
			time.Sleep(1 * time.Hour) // let the DB fill first
			al.reportLoop(wr.pool)
		}()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/flows", col.handleIngest)
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		dbStatus := "degraded"
		if wr.pool != nil {
			dbStatus = "connected"
		}
		_, _ = w.Write([]byte(`{"ok":true,"db":"` + dbStatus + `","redis":` + boolJSON(wr.redisReady) + `}`))
	})

	srv := &http.Server{
		Addr:         cfg.Listen,
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}
	log.Printf("[ingestion] listening on %s", cfg.Listen)
	log.Fatal(srv.ListenAndServe())
}
