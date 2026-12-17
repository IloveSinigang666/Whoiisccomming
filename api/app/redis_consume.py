"""Optional Redis consumer: ingestion -> redis channels -> dashboard WS.
Activated by setting REDIS_ADDR. When absent, the API runs its internal sim."""
import asyncio
import json
import os
import time

from .state import Flow, Threat, state, new_id, annotate_geo_plausibility

REDIS_ADDR = os.environ.get("REDIS_ADDR", "")


async def consume() -> None:
    import redis.asyncio as aioredis

    host, _, port = REDIS_ADDR.partition(":")
    r = aioredis.Redis(host=host, port=int(port or 6379))
    pubsub = r.pubsub()
    await pubsub.subscribe("flows", "threats")
    print(f"[redis] consuming flows+threats from {REDIS_ADDR}")
    try:
        async for msg in pubsub.listen():
            if msg.get("type") != "message":
                continue
            try:
                payload = json.loads(msg["data"])
                kind = payload.get("kind")
                if kind == "flow":
                    f = payload.get("flow", {})
                    flow = Flow(
                        id=f.get("id") or new_id(),
                        src=f.get("src", "0.0.0.0"),
                        srcCountry=f.get("srcCountry", "XX"),
                        port=int(f.get("port", 0)),
                        vol=int(f.get("vol", 0)),
                        type=f.get("type", "normal"),
                        ts=float(f.get("ts") or time.time()),
                        lat=float(f.get("lat", 0)),
                        lon=float(f.get("lon", 0)),
                        source=f.get("source", "agent"),
                        dir=f.get("dir", "in"),
                        sensor=f.get("sensor", ""),
                        knownBad=bool(f.get("knownBad", False)),
                        probe=bool(f.get("probe", False)),
                        proto=f.get("proto", "tcp") or "tcp",
                        isp=f.get("isp", "") or "",
                        asn=f.get("as", "") or f.get("asn", "") or "",
                        proc=f.get("proc", "") or "",
                        domain=f.get("domain", "") or "",
                        pkts=int(f.get("pkts", 0) or 0),
                        rttMs=float(f.get("rttMs", -1) or -1),
                        geoConfidence=f.get("geoConfidence", "") or "",
                        geoSource=f.get("geoSource", "") or "",
                    )
                    # constraint-based geo check: measured RTT vs claimed distance
                    annotate_geo_plausibility(flow)
                    state.add_flow(flow)
                elif kind == "threat":
                    t = payload.get("threat", {})
                    dir_ = t.get("dir", "") or ""
                    # outbound detections (Data Exfil): attribute the actor —
                    # your public IP — alongside the destination
                    host = state.wan.get("ip", "") if dir_ == "out" else ""
                    state.publish_threat(Threat(
                        id=t.get("id") or new_id(),
                        kind=t.get("kind", "Unknown"),
                        desc=t.get("desc", ""),
                        severity=t.get("severity", "medium"),
                        src=t.get("src", "0.0.0.0"),
                        srcCountry=t.get("srcCountry", "XX"),
                        ts=float(t.get("ts") or time.time()),
                        dir=dir_,
                        host=host,
                    ))
            except Exception as e:  # noqa: BLE001
                print(f"[redis] bad message: {e}")
    finally:
        await pubsub.close()
        await r.aclose()
