import asyncio
import os
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .redis_consume import REDIS_ADDR
from .routers import firewall, flows, history, misc, servers
from .state import state
from .ws import router as ws_router



@asynccontextmanager
async def lifespan(app: FastAPI):
    # restore persisted firewall rules + servers (best-effort)
    try:
        from . import db
        for r in db.load_firewall_rules():
            from .state import FirewallRule
            import time
            state.rules[r["ip"]] = FirewallRule(ip=r["ip"], action=r["action"], ts=time.time())
        if state.rules:
            print(f"[firewall] restored {len(state.rules)} persisted rules")
        for s in db.load_servers():
            state.servers[s["ip"]] = {"name": s["name"], "added": time.time()}
        if state.servers:
            print(f"[servers] restored {len(state.servers)} monitored servers")
    except Exception:  # noqa: BLE001
        pass

    task = None
    if REDIS_ADDR:
        # real pipeline: ingestion -> redis -> api -> dashboard WS
        task = asyncio.create_task(_redis_task())

    # real-data background tasks (Phase A): WAN auto-detect + stats from DB
    from .routers.misc import detect_wan_task
    wan_task = asyncio.create_task(detect_wan_task())
    stats_task = asyncio.create_task(_stats_task())

    yield
    if task:
        task.cancel()
    wan_task.cancel()
    stats_task.cancel()


async def _stats_task():
    """Single source of truth for every number on the dashboard.
    Recomputed every 5s from the live bus + TimescaleDB — no random values."""
    while True:
        try:
            by_src = state.active_by_source(60)
            active = sum(v["activeFlows"] for v in by_src.values())
            stats = {
                "activeFlows": active,
                "flowTrend": "—",
                "trafficGb": 0,
                "threats": 0,
                "countries": 0,
                "bySource": by_src,
            }
            try:
                from . import db
                t24 = db.traffic_summary()
                stats["trafficGb"] = round(t24["bytes"] / 1024 ** 3, 1)
                stats["threats"] = t24["threats"]
                stats["countries"] = t24["countries"]
                buckets = db.history(60, "5 minutes")
                if len(buckets) >= 2:
                    a, b = buckets[-2]["flows"], buckets[-1]["flows"]
                    pct = ((b - a) / max(1, a)) * 100
                    stats["flowTrend"] = f"{'+' if b >= a else ''}{pct:.1f}%"
                # baseline anomaly context (QoL): last hour vs 7-day hourly avg
                try:
                    base = db.hourly_baseline()
                    avg = float(base.get("avg_hour_bytes") or 0)
                    now = float(base.get("last_hour_bytes") or 0)
                    ratio = (now / avg) if avg > 1_000_000 else 0
                    stats["baseline"] = {
                        "avgMb": round(avg / 1024 ** 2, 1),
                        "nowMb": round(now / 1024 ** 2, 1),
                        "ratio": round(ratio, 1),
                        "flag": bool(ratio >= 2.5 and now - avg > 50 * 1024 ** 2),
                    }
                except Exception:  # noqa: BLE001 — baseline is optional garnish
                    pass
            except Exception:  # noqa: BLE001 — no DB: keep live counts, dash the rest
                pass
            state.stats = stats
            state.hub.publish({"kind": "stats", "stats": stats})
            # retention fallback: manual prune when timescale policies are unavailable
            if state.retention.get("mode") == "delete" and state.retention.get("days", 0) > 0:
                if time.time() - state.retention.get("lastPrune", 0) > 900:
                    state.retention["lastPrune"] = time.time()
                    try:
                        from . import db
                        db.prune_older_than(state.retention["days"])
                    except Exception:  # noqa: BLE001
                        pass
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(5)


async def _redis_task():
    from .redis_consume import consume
    while True:
        try:
            await consume()
        except Exception as e:  # noqa: BLE001
            print(f"[redis] consumer error ({e}) — retrying in 3s")
            await asyncio.sleep(3)


app = FastAPI(title="Who is comming API", version="0.2.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # tighten for production deployments
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(flows.router)
app.include_router(history.router)
app.include_router(firewall.router)
app.include_router(misc.router)
app.include_router(servers.router)
app.include_router(ws_router)


@app.get("/health")
def health():
    return {"ok": True, "subs": state.hub.count, "recent": len(state.recent),
            "mode": "redis" if REDIS_ADDR else "real"}


@app.get("/metrics")
def metrics():
    """R14: Prometheus-style metrics for Grafana/external scrapers."""
    from fastapi import Response
    data = servers.overview()
    lines = [
        "# TYPE whoiscomming_flows_per_minute gauge",
        "whoiscomming_flows_per_minute_real %d" % data["flowsPerMinReal"],
        "whoiscomming_flows_per_minute_in %d" % data["inPerMin"],
        "whoiscomming_flows_per_minute_out %d" % data["outPerMin"],
        "# TYPE whoiscomming_threats_today gauge",
        "whoiscomming_threats_today %d" % data["threatsToday"],
        "# TYPE whoiscomming_devices_online gauge",
        "whoiscomming_devices_online %d" % data["devicesOnline"],
        "# TYPE whoiscomming_flows_stored gauge",
        "whoiscomming_flows_stored %d" % data["reportsRows"],
        "# TYPE whoiscomming_servers_monitored gauge",
        "whoiscomming_servers_monitored %d" % data["servers"],
        "# TYPE whoiscomming_sensors_online gauge",
        "whoiscomming_sensors_online %d" % data["sensorsOnline"],
    ]
    return Response(content="\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")
