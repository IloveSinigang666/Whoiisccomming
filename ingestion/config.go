package main

import (
	"os"
	"strconv"
)

// Config is sourced entirely from environment variables.
type Config struct {
	Listen       string // HTTP listen addr
	TimescaleDSN string
	RedisAddr    string // empty = disable publish
	GeoDBPath    string // mmdb geo DB (DB-IP City Lite preferred, GeoLite2 fallback)
	BatchSize    int
	FlushMS      int
}

func cfgFromEnv() Config {
	return Config{
		Listen:       envOr("LISTEN", ":9100"),
		TimescaleDSN: envOr("TIMESCALE_DSN", "postgres://netscope:netscope@localhost:5432/netscope"),
		RedisAddr:    os.Getenv("REDIS_ADDR"), // e.g. "localhost:6379"
		GeoDBPath:    envOr("GEO_DB", "./data/GeoLite2-Country.mmdb"),
		BatchSize:    envInt("BATCH_SIZE", 200),
		FlushMS:      envInt("FLUSH_MS", 500),
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envFloat(key string, def float64) float64 {
	if v := os.Getenv(key); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return def
}
