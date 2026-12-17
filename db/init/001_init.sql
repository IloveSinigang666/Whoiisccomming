-- NetScope schema (auto-executed on first TimescaleDB container start)
CREATE EXTENSION IF NOT EXISTS timescaledb;

CREATE TABLE IF NOT EXISTS flows (
    ts          TIMESTAMPTZ NOT NULL,
    src_ip      TEXT        NOT NULL,
    src_country TEXT,
    dst_port    INT,
    vol         BIGINT,
    flow_type   TEXT,          -- normal | susp | attack
    lat         DOUBLE PRECISION,
    lon         DOUBLE PRECISION,
    source      TEXT NOT NULL DEFAULT 'agent',  -- sim | agent | agent-win
    dir         TEXT NOT NULL DEFAULT 'in'      -- in | out
);

SELECT create_hypertable('flows', 'ts', if_not_exists => TRUE, migrate_data => TRUE);

CREATE INDEX IF NOT EXISTS idx_flows_type_time ON flows (flow_type, ts DESC);
CREATE INDEX IF NOT EXISTS idx_flows_country ON flows (src_country, ts DESC);

-- long-term retention: keep 90 days of raw flows
SELECT add_retention_policy('flows', INTERVAL '90 days', if_not_exists => TRUE);

-- detection engine output (Phase 4)
CREATE TABLE IF NOT EXISTS threats (
    ts          TIMESTAMPTZ NOT NULL,
    kind        TEXT        NOT NULL,   -- Port Scan | Conn Flood | DDoS Burst | Volume Spike
    severity    TEXT,                   -- critical | high | medium | low
    src         TEXT,
    src_country TEXT,
    descr       TEXT
);
SELECT create_hypertable('threats', 'ts', if_not_exists => TRUE, migrate_data => TRUE);
CREATE INDEX IF NOT EXISTS idx_threats_kind_time ON threats (kind, ts DESC);

-- keep 180 days of threat history
SELECT add_retention_policy('threats', INTERVAL '180 days', if_not_exists => TRUE);

-- firewall rules (Phase 6): dashboard Action Panel ↔ kernel XDP enforcement
CREATE TABLE IF NOT EXISTS firewall_rules (
    ip     TEXT PRIMARY KEY,
    action TEXT NOT NULL,   -- blocked | blocked24 | ratelimit
    ts     TIMESTAMPTZ NOT NULL DEFAULT now()
);
