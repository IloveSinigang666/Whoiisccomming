# NetScope - "Who is coming?"

![NetScope dashboard](whosiscomming.png)

Local network monitoring console: see who's on your network, who's sending
requests, who you're interacting with, and who's attacking you, all on a
real-time world map.

Design source of truth: `mockup.html` (locked).

## Getting started

**1. Download the project:**

```bash
git clone https://github.com/IloveSinigang666/Whoiisccomming.git
cd Whoiisccomming
```

No git installed? On GitHub, click the green **Code** button → **Download ZIP**, then unzip it.

**2. Pick a mode:**

| Mode | Prerequisites | Instructions |
|------|---------------|--------------|
| Full stack (easiest) | [Docker Desktop](https://www.docker.com/products/docker-desktop/) (or Docker Engine on Linux/WSL2) | [Run: full stack](#run-full-stack-docker-desktop-or-wsl2) |
| Dev (no Docker) | Python 3.11+ and Node.js 18+ | [Run: dev](#run-dev-no-docker-graceful-degradation) |

**3. Optional:** add a free [DB-IP / GeoLite2](#geolite2-free-optional-but-recommended) database for city-level map coordinates.

## Structure

```
who-is-coming/
├── dashboard/   React + TS + Vite + Leaflet (the locked design, ported)
├── api/         FastAPI: WebSocket stream + REST + firewall + history queries
├── ingestion/   Go: flow persistence (TimescaleDB) + Redis fan-out + GeoLite2
├── db/init/     TimescaleDB schema (hypertable + retention policy)
├── mockup.html  Locked UI design reference
└── docker-compose.yml  full stack: timescaledb, redis, ingestion, api, dashboard
```

## Data flow (Phase 2)

```
[eBPF agent (Phase 3)] ──POST /v1/flows──┐
                                         ▼
                                    Go ingestion ──batch INSERT──► TimescaleDB (90d retention)
                                         │
                                         └──PUBLISH flows──► Redis ──► API ──WS──► dashboard
```

## Run: full stack (Docker Desktop or WSL2)

```bash
docker compose up --build
# landing    → http://localhost:3000
# dashboard  → http://localhost:3000/app
# api        → http://localhost:8000/health
# ingestion  → http://localhost:9100/health
```

## Run: dev (no docker, graceful degradation)

```bash
cd api && pip install -r requirements.txt && uvicorn app.main:app --reload --port 8000
cd dashboard && npm install && npm run dev
```

- No `REDIS_ADDR` → API serves the live HTTP-ingest stream only (real data; there is no simulator).
- `REDIS_ADDR=localhost:6379` → API consumes the real ingestion stream.
- `TIMESCALE_DSN` unset → history endpoints return a clean 503.

## GeoLite2 (free, optional but recommended)

1. Register: https://www.maxmind.com/en/geolite-registration
2. Download `GeoLite2-Country.mmdb` → put it in `./data/`
   (API reads `api/data/`, ingestion reads `./data/`, mounted to `/data` in compose)
3. Restart. Both services log `[geo] loaded GeoLite2` when active.
   Without it: static country table fallback (dev only).

## Endpoints

| Method | Path | Purpose |
|--------|------|---------|
| GET  | `/health` | liveness + subscriber count |
| GET  | `/api/flows/recent?limit=100` | recent flow events (proto/isp/asn/proc/domain included) |
| GET  | `/api/stats` | dashboard counters + 7-day hourly baseline |
| GET  | `/api/resolve?ips=a,b,c` | batched PTR hostnames (server-side cached) |
| GET/POST | `/api/retention` | flow/threat retention days (query `?days=1\|7\|30\|0`) |
| GET  | `/api/report/daily.csv` | one-click daily report download |
| GET  | `/api/history?minutes=60&bucket=1 minute` | time-bucketed aggregates (TimescaleDB) |
| GET  | `/api/history/top-sources?minutes=60` | top attack/susp countries |
| GET  | `/api/firewall` | current rules |
| POST | `/api/firewall` | `{action: block\|block24\|ratelimit\|allow, ip, ttl?: minutes}`; TTL rules auto-expire |
| DELETE | `/api/firewall/{ip}` | remove rule |
| WS   | `/ws` | stream: `flow`, `threat`, `stats`, `firewall`, `device` |

Ingestion (Go) endpoints:

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/v1/flows` | agent batch ingest: `{"flows":[...]}` (fields: proto, isp, as, proc, domain) |
| GET  | `/health` | db/redis status |

## Performance (running locally)

- eBPF/XDP agent (Phase 2): kernel-level capture, ~1-3% CPU, negligible.
- API + dashboard: light; Leaflet canvas renders thousands of arcs fine.
- No impact on your network traffic: read-only monitoring.
- eBPF needs **Linux**; on Windows run the agent/API in WSL2. To see the
  whole LAN, run the agent on a gateway/router/Linux box later.

## Phase 3 - eBPF/XDP agent (Linux only)

The agent attaches an XDP program to a NIC: packets are parsed in the kernel
driver path (zero-copy, observe-only), 5-tuple flows aggregate in an LRU map,
and the Go loader exports per-window deltas to ingestion every second.

```
NIC ──XDP──► kernel LRU flow map ──poll──► Go loader ──POST /v1/flows──► ingestion
```

Volume-based tagging preview (Phase 4 thresholds, tunable):
`SUSP_BPS` (default 500KB/s per src) and `ATTACK_BPS` (default 2MB/s per src).

**Run with Docker (recommended):**

```bash
docker compose up --build agent     # privileged, host network (Linux only)
# env: IFACE=eth0  INGEST_URL=...  WAN_IP=... (optional kernel-side filter)
```

**Run natively (Linux/WSL2 with clang + libbpf-dev):**

```bash
cd agent && make            # builds flowtrack_bpfel.o + netscope-agent
sudo WAN_IP=1.2.3.4 IFACE=eth0 INGEST_URL=http://localhost:9100/v1/flows ./netscope-agent
```

Notes:
- Windows host: run via Docker/WSL2; XDP sees traffic inside the Linux VM
  (for whole-LAN visibility run the agent on a Linux gateway/router box).
- `XDP_MODE=drv` switches to native driver mode on supported NICs (faster).
- Idle flows (>30s, `IDLE_S`) are flushed and evicted; LRU caps at 262k flows.

## Phase 4 - Detection engine (in the Go ingestion service)

Every flow passes through the detector before persistence. All rules are
network-layer (5-tuple + byte deltas), no payload inspection needed.

| Detection | Trigger (per src, per window) | Severity ladder |
|-----------|------------------------------|-----------------|
| **Port Scan** | ≥ `SCAN_PORTS` (15) distinct dst ports | high → critical at 3× |
| **Conn Flood** | ≥ `CONN_FLOOD` (20) distinct src ports → one dst port (brute-force pattern on SSH/RDP/etc) | high → critical at 3× |
| **DDoS Burst** | ≥ `VOL_ATTACK_KB` (4MB) in window | critical |
| **Volume Spike** | ≥ `VOL_SUSP_KB` (1MB) in window | medium |

- Evaluation window: `DETECT_WINDOW_S` (10s). Cooldown: `DETECT_COOLDOWN_S` (30s)
  per kind+src, so no alert spam. Disable with `DETECT=0`.
- Threats are persisted to a TimescaleDB `threats` hypertable (180-day retention)
  and published on Redis `threats` → API → dashboard threat feed in real time.
- Unit-tested: `cd ingestion && go test ./...` (8 tests: scan, flood, volume,
  cooldown suppress/expiry, silence on normal traffic).

**History endpoint:** `GET /api/threats/recent?limit=50&kind=Port%20Scan`

## Phase 6 - Enforcement loop + Alerting

**Kernel enforcement (the Action Panel is now real):**

```
Dashboard [Block /24] → API (persist to TimescaleDB) → GET /api/firewall
        ↑                                                 │ (agent polls every 5s)
        └── WebSocket broadcast ◄── Redis ◄── ingestion    ▼
                                              agent syncs kernel LPM blocklist
                                              → XDP returns XDP_DROP at the NIC
```

- `agent/bpf/flowtrack.bpf.c`: `BPF_MAP_TYPE_LPM_TRIE` blocklist: `/32` (Block IP)
  and `/24` (Block /24) prefixes; blocked sources are dropped **before L4 parsing**.
- `agent/loader/rulesync.go`: polls `FIREWALL_URL` (default 5s), diffs, converges
  the kernel map, logs every add/remove. `ratelimit` stays userspace-only (documented).
- Rules persist in the `firewall_rules` table, so blocks survive API restarts.

**Alerting** (ingestion env, all optional, severity-gated by `ALERT_MIN_SEVERITY`):

| Channel | Env vars |
|---------|----------|
| Webhook (Slack/Discord/generic) | `ALERT_WEBHOOK_URL` |
| Telegram | `ALERT_TELEGRAM_TOKEN`, `ALERT_TELEGRAM_CHAT` |
| Email (SMTP) | `ALERT_SMTP_HOST/PORT/USER/PASS`, `ALERT_EMAIL_FROM/TO` |

Every alert: `[NetScope][CRITICAL] DDoS Burst from 1.2.3.4 (CN): 4.2 MB from one source in 10s`

## Roadmap

- [x] Phase 0 - locked UI design (`mockup.html`)
- [x] Phase 1 - dashboard port + FastAPI (WS, REST, firewall rules, sim)
- [x] Phase 2 - Go ingestion + TimescaleDB (retention) + Redis fan-out + GeoLite2 + history API
- [x] Phase 3 - eBPF/XDP flow-tracking agent (Linux; Docker build, WAN-IP kernel filter, delta export)
- [x] Phase 4 - detection engine (port scan, conn flood, DDoS/volume; TimescaleDB threats table + unit tests)
- [x] Phase 5 - dashboard history views (Reports panel: traffic chart, top sources, detection history; 1H/6H/24H)
- [x] Phase 6 - kernel enforcement (XDP LPM blocklist synced from Action Panel) + alerting (webhook/Telegram/email) + rule persistence
- [x] Batch 1 - DDoS-subsystem removal + 6-part trajectory rework + Overview board + IP Intel & Servers (probe + map pin)
- [x] Batch 2 - beaconing detection, new-device/port alerts, session view, protocol breakdown, port risk hints
- [x] Batch 3 - time-travel scrubber, Ctrl+K palette, watchlist, raw log, quarantine (kernel SYN drop)
- [x] Batch 4 - Prometheus `/metrics` endpoint + daily email report
- [x] Batch 5 (QoL) - DNS/SNI + process attribution (Windows collector), PTR hostnames, Host columns,
      Talkers tab, canvas arc renderer, country heat bubbles, arc-click IP drawer, Block-30m TTL rules,
      auto-quarantine proposals, desktop notifications, CSV exports, rate sparkline, 7-day baseline chip,
      configurable retention (1/7/30d), sensor aging, fleet deploy helper (private IPs never flagged known-bad)
- [ ] Future ideas - router (OpenWrt) agent port
