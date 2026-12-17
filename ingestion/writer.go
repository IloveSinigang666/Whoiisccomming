package main

import (
	"context"
	"encoding/json"
	"log"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func strconvItoa(n int) string { return strconv.Itoa(n) }

// writer batches flows into TimescaleDB and fans them out on Redis pub/sub.
type writer struct {
	cfg        Config
	ch         <-chan Flow
	threats    <-chan Threat
	alerter    *alerter // nil = alerting disabled
	pool       *pgxpool.Pool
	rdb        *redis.Client
	rdbPtr     atomic.Pointer[redis.Client] // safe cross-goroutine handle (baseline EWMA)
	redisReady bool
}

// Redis returns the pub/sub client once connected, nil before that. Safe to
// call from any goroutine (the field itself is only written by connectRedis).
func (w *writer) Redis() *redis.Client {
	return w.rdbPtr.Load()
}

func newWriter(cfg Config, ch <-chan Flow, threats <-chan Threat, al *alerter) *writer {
	return &writer{cfg: cfg, ch: ch, threats: threats, alerter: al}
}

// connectDB retries until TimescaleDB is reachable; the service stays up
// (redis-only mode) in the meantime.
func (w *writer) connectDB() {
	ctx := context.Background()
	for attempt := 1; ; attempt++ {
		pool, err := pgxpool.New(ctx, w.cfg.TimescaleDSN)
		if err == nil {
			if err := pool.Ping(ctx); err == nil {
				w.pool = pool
				log.Println("[db] connected to TimescaleDB")
				w.ensureSchema(ctx)
				return
			}
			pool.Close()
		}
		if attempt%10 == 1 {
			log.Printf("[db] not reachable yet (%v) — retrying", err)
		}
		time.Sleep(3 * time.Second)
	}
}

// ensureSchema creates the tables if the DB predates them (idempotent).
func (w *writer) ensureSchema(ctx context.Context) {
	const ddl = `
	CREATE EXTENSION IF NOT EXISTS timescaledb;
	CREATE TABLE IF NOT EXISTS flows (
	    ts          TIMESTAMPTZ NOT NULL,
	    src_ip      TEXT        NOT NULL,
	    src_country TEXT,
	    dst_port    INT,
	    vol         BIGINT,
	    flow_type   TEXT,
	    lat         DOUBLE PRECISION,
	    lon         DOUBLE PRECISION,
	    source      TEXT NOT NULL DEFAULT 'agent',
	    dir         TEXT NOT NULL DEFAULT 'in'
	);
	SELECT create_hypertable('flows', 'ts', if_not_exists => TRUE, migrate_data => TRUE);
	ALTER TABLE flows ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'agent';
	ALTER TABLE flows ADD COLUMN IF NOT EXISTS dir TEXT NOT NULL DEFAULT 'in';
	ALTER TABLE flows ADD COLUMN IF NOT EXISTS proto TEXT NOT NULL DEFAULT 'tcp';
	ALTER TABLE flows ADD COLUMN IF NOT EXISTS isp TEXT NOT NULL DEFAULT '';
	ALTER TABLE flows ADD COLUMN IF NOT EXISTS asname TEXT NOT NULL DEFAULT '';
	ALTER TABLE flows ADD COLUMN IF NOT EXISTS proc TEXT NOT NULL DEFAULT '';
	ALTER TABLE flows ADD COLUMN IF NOT EXISTS domain TEXT NOT NULL DEFAULT '';
	ALTER TABLE flows ADD COLUMN IF NOT EXISTS rtt_ms DOUBLE PRECISION;
	ALTER TABLE flows ADD COLUMN IF NOT EXISTS pkts BIGINT;
	CREATE TABLE IF NOT EXISTS threats (
	    ts          TIMESTAMPTZ NOT NULL,
	    kind        TEXT        NOT NULL,
	    severity    TEXT,
	    src         TEXT,
	    src_country TEXT,
	    descr       TEXT
	);
	CREATE TABLE IF NOT EXISTS firewall_rules (
	    ip     TEXT PRIMARY KEY,
	    action TEXT NOT NULL,
	    ts     TIMESTAMPTZ NOT NULL DEFAULT now()
	);
	CREATE TABLE IF NOT EXISTS servers (
	    ip   TEXT PRIMARY KEY,
	    name TEXT,
	    added TIMESTAMPTZ NOT NULL DEFAULT now()
	);
	`
	if _, err := w.pool.Exec(ctx, ddl); err != nil {
		log.Printf("[db] schema ensure failed (non-fatal): %v", err)
	}
}

func (w *writer) connectRedis() {
	if w.cfg.RedisAddr == "" {
		log.Println("[redis] REDIS_ADDR empty — publishing disabled")
		return
	}
	w.rdb = redis.NewClient(&redis.Options{Addr: w.cfg.RedisAddr})
	w.rdbPtr.Store(w.rdb)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := w.rdb.Ping(ctx).Err(); err != nil {
		log.Printf("[redis] not reachable (%v) — will retry on flush", err)
		return
	}
	w.redisReady = true
	log.Println("[redis] connected at", w.cfg.RedisAddr)
}

// run is the batching flush loop for flows + threats.
func (w *writer) run() {
	if w.pool == nil {
		go w.connectDB()
	}
	ticker := time.NewTicker(time.Duration(w.cfg.FlushMS) * time.Millisecond)
	defer ticker.Stop()

	flowBatch := make([]Flow, 0, w.cfg.BatchSize)
	var threatBatch []Threat

	for {
		select {
		case f := <-w.ch:
			flowBatch = append(flowBatch, f)
			if len(flowBatch) >= w.cfg.BatchSize {
				w.flush(flowBatch, nil)
				flowBatch = make([]Flow, 0, w.cfg.BatchSize)
			}
		case t := <-w.threats:
			threatBatch = append(threatBatch, t)
			if len(threatBatch) >= 64 {
				w.flush(flowBatch, threatBatch)
				threatBatch = nil
			}
		case <-ticker.C:
			if len(flowBatch) > 0 || len(threatBatch) > 0 {
				w.flush(flowBatch, threatBatch)
				flowBatch = make([]Flow, 0, w.cfg.BatchSize)
				threatBatch = nil
			}
		}
	}
}

func (w *writer) flush(batch []Flow, threats []Threat) {
	ctx := context.Background()

	// 1) persist
	if w.pool != nil {
		if len(batch) > 0 {
			if err := w.insertBatch(ctx, batch); err != nil {
				log.Printf("[db] insert failed: %v", err)
			}
		}
		if len(threats) > 0 {
			if err := w.insertThreats(ctx, threats); err != nil {
				log.Printf("[db] threat insert failed: %v", err)
			}
		}
	}

	// 2) publish for the API's WebSocket fan-out
	if w.rdb != nil {
		pipe := w.rdb.Pipeline()
		for _, f := range batch {
			payload, _ := json.Marshal(map[string]any{"kind": "flow", "flow": f})
			pipe.Publish(ctx, "flows", payload)
		}
		for _, t := range threats {
			payload, _ := json.Marshal(map[string]any{"kind": "threat", "threat": t})
			pipe.Publish(ctx, "threats", payload)
		}
		if _, err := pipe.Exec(ctx); err != nil {
			log.Printf("[redis] publish failed: %v", err)
		}
	}

	// 3) alerting (Phase 6): webhook / telegram / email, severity-gated
	if w.alerter != nil {
		for _, t := range threats {
			w.alerter.Dispatch(t)
		}
	}
}

func (w *writer) insertThreats(ctx context.Context, threats []Threat) error {
	sql := `INSERT INTO threats (ts, kind, severity, src, src_country, descr) VALUES ` +
		placeholdersN(len(threats), 6)
	args := make([]any, 0, len(threats)*6)
	for _, t := range threats {
		args = append(args,
			time.Unix(int64(t.TS), 0).UTC(),
			t.Kind, t.Severity, t.Src, t.SrcCountry, t.Desc,
		)
	}
	_, err := w.pool.Exec(ctx, sql, args...)
	return err
}

func (w *writer) insertBatch(ctx context.Context, batch []Flow) error {
	sql := `INSERT INTO flows (ts, src_ip, src_country, dst_port, vol, flow_type, lat, lon, source, dir, proto, isp, asname, proc, domain, rtt_ms, pkts) VALUES ` +
		placeholdersN(len(batch), 17)
	args := make([]any, 0, len(batch)*17)
	for _, f := range batch {
		src := f.Source
		if src == "" {
			src = "agent"
		}
		dir := f.Dir
		if dir == "" {
			dir = "in"
		}
		proto := f.Proto
		if proto == "" {
			proto = "tcp"
		}
		rtt := any(nil)
		if f.RttMs > 0 {
			rtt = f.RttMs // measured RTT; nil when unknown (-1)
		}
		args = append(args,
			time.Unix(int64(f.TS), 0).UTC(),
			f.Src, f.SrcCountry, f.Port, f.Vol, f.Type, f.Lat, f.Lon, src, dir, proto,
			f.Isp, f.As, f.Proc, f.Domain, rtt, f.Pkts,
		)
	}
	_, err := w.pool.Exec(ctx, sql, args...)
	return err
}

// placeholdersN builds "($1..$c),($(c+1)..$2c),..." for n rows × c columns.
func placeholdersN(n, cols int) string {
	s := ""
	for r := 0; r < n; r++ {
		if r > 0 {
			s += ","
		}
		s += "("
		for c := 0; c < cols; c++ {
			if c > 0 {
				s += ","
			}
			s += "$" + strconvItoa(r*cols+c+1)
		}
		s += ")"
	}
	return s
}
