"""⚔ Server registry, IP intel (with active probing), and console overview."""
import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter
from pydantic import BaseModel

from .. import db, intel
from ..state import state

router = APIRouter(prefix="/api", tags=["servers"])

PROBE_PORTS = [443, 80, 22, 3389, 8080, 3306, 8443, 53, 445, 23]


# ---------- IP Intel (any IP: geo + reputation + active probe) ----------

class IpReq(BaseModel):
    ip: str


def _tcp_probe(ip: str, port: int, timeout: float = 1.5) -> dict:
    t0 = time.time()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return {"port": port, "open": True, "ms": round((time.time() - t0) * 1000)}
    except Exception:  # noqa: BLE001
        return {"port": port, "open": False, "ms": None}


def _geo_lookup(ip: str) -> dict:
    """ip-api with full fields (country, city, ISP, ASN, lat/lon)."""
    try:
        import json as _json
        import urllib.request
        url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,lat,lon,isp,org,as"
        with urllib.request.urlopen(url, timeout=6) as r:
            d = _json.loads(r.read().decode())
        if d.get("status") == "success":
            return {
                "country": d.get("country", ""), "countryCode": d.get("countryCode", ""),
                "city": d.get("city", ""), "isp": d.get("isp", ""), "as": d.get("as", ""),
                "lat": d.get("lat", 0), "lon": d.get("lon", 0),
            }
    except Exception:  # noqa: BLE001
        pass
    return {"country": "", "countryCode": "", "city": "", "isp": "", "as": "", "lat": 0, "lon": 0}


@router.post("/ipintel")
def ip_intel(req: IpReq):
    ip = req.ip.strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        # hostname: resolve first
        try:
            ip = socket.gethostbyname(ip)
        except Exception:  # noqa: BLE001
            return {"error": f"could not resolve '{req.ip}'"}

    geo = _geo_lookup(ip)
    bad = intel.known_bad(ip)

    with ThreadPoolExecutor(max_workers=len(PROBE_PORTS)) as ex:
        ports = list(ex.map(lambda p: _tcp_probe(ip, p), PROBE_PORTS))
    open_ports = [p for p in ports if p["open"]]
    latency = round(sum(p["ms"] for p in open_ports) / len(open_ports)) if open_ports else None

    # relationship: this host's history with the IP (DB first, live bus fallback)
    rel = {"flows": 0, "bytes": 0, "firstSeen": None, "lastSeen": None,
           "byDir": {}, "topPorts": []}
    try:
        rel = db.ip_relationship(ip)
    except Exception:  # noqa: BLE001 — no DB: live recent only
        now = time.time()
        rows = [f for f in state.recent if f.src == ip]
        if rows:
            rel = {
                "flows": len(rows),
                "bytes": sum(f.vol for f in rows),
                "firstSeen": min(f.ts for f in rows),
                "lastSeen": max(f.ts for f in rows),
                "byDir": {},
                "topPorts": [],
            }

    return {
        "ip": ip,
        "geo": geo,
        "knownBad": bad,
        "probe": {"ports": ports, "latencyMs": latency},
        "relationship": rel,
    }


# ---------- Monitored servers (machines you own, via sensor id) ----------

class ServerReq(BaseModel):
    ip: str
    name: str = ""


@router.get("/servers")
def list_servers():
    now = time.time()
    out = []
    for ip, s in state.servers.items():
        rows = [f for f in state.recent if f.src == ip and now - f.ts <= 60]
        geo = next(({"lat": f.lat, "lon": f.lon} for f in state.recent
                    if f.src == ip and (f.lat or f.lon)), {"lat": None, "lon": None})
        out.append({
            "ip": ip, "name": s.get("name", ""), "online": bool(rows),
            "flows60s": len(rows),
            "bytes24h": _bytes24h(ip),
            "lastSeen": max((f.ts for f in state.recent if f.src == ip), default=s.get("added", 0)),
            **geo,
        })
    return {"servers": out, "count": len(out)}


def _bytes24h(ip: str) -> int:
    try:
        return db.ip_bytes_24h(ip)
    except Exception:  # noqa: BLE001
        return 0


@router.post("/servers")
def add_server(req: ServerReq):
    ip = req.ip.strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return {"ok": False, "error": "invalid IP"}
    state.servers[ip] = {"name": req.name or ip, "added": time.time()}
    try:
        db.save_server(ip, req.name or ip)
    except Exception:  # noqa: BLE001
        pass
    return {"ok": True, "ip": ip}


@router.delete("/servers/{ip}")
def del_server(ip: str):
    state.servers.pop(ip, None)
    try:
        db.delete_server(ip)
    except Exception:  # noqa: BLE001
        pass
    return {"ok": True}


@router.get("/fleet")
def sensor_fleet():
    """Sensor fleet: derived from the live flow stream."""
    now = time.time()
    seen: dict[str, dict] = {}
    for f in state.recent:
        if now - f.ts > 60:
            continue
        s = seen.setdefault(f.sensor or f.source, {
            "id": f.sensor or f.source, "source": f.source,
            "flows": 0, "lastSeen": 0,
        })
        s["flows"] += 1
        s["lastSeen"] = max(s["lastSeen"], f.ts)
    out = []
    for s in seen.values():
        s["online"] = (now - s["lastSeen"]) < 10
        out.append(s)
    return {"sensors": sorted(out, key=lambda x: -x["flows"]), "count": len(out)}


# ---------- Console overview (one-glance status board) ----------

@router.get("/overview")
def overview():
    now = time.time()
    recent = [f for f in state.recent if now - f.ts <= 60]
    real = [f for f in recent if f.source != "sim"]
    sensors_online = len({f.sensor for f in real if now - f.ts <= 10})

    data = {
        "flowsPerMinReal": len(real),
        "inPerMin": sum(1 for f in real if f.dir != "out"),
        "outPerMin": sum(1 for f in real if f.dir == "out"),
        "devicesOnline": sum(1 for d in state.devices.values() if now - d["lastSeen"] < 120),
        "threatsToday": 0,
        "reportsRows": 0,
        "servers": len(state.servers),
        "sensorsOnline": sensors_online,
        "cpu": state.system.get("cpuPercent") if state.system else None,
        "mem": state.system.get("memPercent") if state.system else None,
    }
    try:
        data["threatsToday"] = db.threat_count_today()
        data["reportsRows"] = db.flow_count()
        data["beaconsToday"] = db.threat_kind_count_today("Beaconing")
        data["alertsCount"] = len(state.alerts)
    except Exception:  # noqa: BLE001 — no DB
        pass
    return data


@router.post("/watchlist")
def watchlist(req: dict):
    """R11: per-IP 24h stats for the dashboard watchlist."""
    ips = [str(i) for i in (req.get("ips") or [])][:50]
    return {"rows": db.watchlist_stats(ips)}
