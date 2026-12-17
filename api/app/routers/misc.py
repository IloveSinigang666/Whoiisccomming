"""Real-data endpoints: WAN IP, system metrics, LAN devices."""
import time

from fastapi import APIRouter
from pydantic import BaseModel

from .. import db
from ..state import state, haversine_km

router = APIRouter(prefix="/api", tags=["host"])


# ---------- WAN IP ----------


@router.get('/wan')
def get_wan():
    wan = dict(state.wan)
    ip = wan.get('ip', '')
    if ip and 'lat' not in wan:
        try:
            import json as _json
            import urllib.request
            url = f"http://ip-api.com/json/{ip}?fields=status,lat,lon"
            with urllib.request.urlopen(url, timeout=5) as r:
                d = _json.loads(r.read().decode())
            if d.get("status") == "success":
                wan["lat"] = d["lat"]
                wan["lon"] = d["lon"]
                # persist the auto-detected WAN geo as the fallback vantage for
                # the RTT plausibility check (manual homeGeo still wins)
                if state.wan.get("ip") == ip:
                    state.wan["lat"] = d["lat"]
                    state.wan["lon"] = d["lon"]
        except Exception:
            pass
    return wan



class WanReq(BaseModel):
    ip: str


@router.post("/wan")
def set_wan(req: WanReq):
    ip = req.ip.strip()
    if not ip:
        state.wan = {"ip": "", "mode": "detecting"}
        return {"ok": True}
    import ipaddress
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return {"ok": False, "error": "invalid IP"}
    state.wan = {"ip": ip, "mode": "manual"}
    return {"ok": True, "ip": ip, "mode": "manual"}


class WanGeoReq(BaseModel):
    """Manual home position (from the dashboard's precise-location or manual
    coordinates). Used by the RTT plausibility check as the vantage point."""
    lat: float
    lon: float


@router.post("/wan/geo")
def set_wan_geo(req: WanGeoReq):
    if abs(req.lat) > 90 or abs(req.lon) > 180:
        return {"ok": False, "error": "invalid coordinates"}
    state.homeGeo = {"lat": req.lat, "lon": req.lon}
    return {"ok": True, "lat": req.lat, "lon": req.lon}


# ---------- Deep inspect (user-approved ICMP probe burst, single vantage) ----------

class DeepRequest(BaseModel):
    ip: str


@router.post("/deep-inspect/request")
def deep_inspect_request(req: DeepRequest):
    import ipaddress
    try:
        ip = ipaddress.ip_address(req.ip.strip())
    except ValueError:
        return {"ok": False, "error": "invalid IP"}
    if ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_link_local:
        return {"ok": False, "error": "not a public IP"}
    ok, msg = state.request_deep_inspect(req.ip.strip())
    return {"ok": ok, "message": msg}


@router.get("/deep-inspect/queue")
def deep_inspect_queue(hostname: str = ""):
    """Collector polls this every 2 s; queue depth 1 — latest request wins."""
    return {"ip": state.pop_deep_inspect() or ""}


@router.post("/deep-inspect/result")
def deep_inspect_result(res: dict):
    ip = res.get("ip", "")
    if not ip:
        return {"ok": False, "error": "missing ip"}
    # verdict: measured RTT constraint vs the geo DB's claimed position
    min_rtt = res.get("minRttMs", -1)
    max_km = res.get("maxKm", 0)
    claimed = state.claimed_geo_for(ip)
    home = state.homeGeo or state.wan
    has_home = bool(home.get("lat") and home.get("lon"))
    if not has_home:
        verdict = "no home position set — set it in Settings to get the distance constraint"
    elif not (min_rtt and min_rtt > 0):
        verdict = "target did not answer ICMP — RTT constraint unavailable"
    elif not (claimed[0] and claimed[1]):
        verdict = (f"min RTT {min_rtt:.1f} ms → the target can be at most {max_km:.0f} km "
                   f"from you; no claimed geo to check")
    else:
        dist = haversine_km(home["lat"], home["lon"], claimed[0], claimed[1])
        if dist <= max_km:
            verdict = (f"measured min RTT {min_rtt:.1f} ms → at most {max_km:.0f} km away; "
                       f"claimed geo is {dist:.0f} km — CONSISTENT (measured from your machine)")
        else:
            verdict = (f"measured min RTT {min_rtt:.1f} ms → at most {max_km:.0f} km away; "
                       f"claimed geo is {dist:.0f} km — IMPLAUSIBLE (measured from your machine)")
    lm = _nearest_landmark(min_rtt, res.get("landmarks", []))
    if lm:
        verdict += f" · {lm}"
    res["verdict"] = verdict
    state.store_deep_result(res)
    return {"ok": True}


def _nearest_landmark(min_rtt: float, landmarks: list) -> str:
    """Bracketing text: the first landmark (sorted by RTT) that answers no
    faster than the target. "closer than X" reads better than "consistent with"
    when nothing brackets the target from below."""
    try:
        lms = sorted(landmarks, key=lambda l: l.get("rttMs", 9e9))
        for lm in lms:
            if lm.get("rttMs", 9e9) >= min_rtt > 0:
                name = lm.get("name", "")
                if name:
                    return f"closer than {name}"
    except Exception:  # noqa: BLE001
        pass
    return ""


@router.get("/deep-inspect/{ip}")
def deep_inspect_get(ip: str):
    return {"ip": ip, "result": state.get_deep_result(ip)}


async def detect_wan_task():
    """Auto-detect the real public IP (runs until it succeeds, then hourly)."""
    import asyncio
    import json
    import urllib.request

    while True:
        if state.wan.get("mode") != "manual":
            for url in ("https://api.ipify.org?format=json", "https://api64.ipify.org?format=json"):
                try:
                    def fetch(u=url):
                        with urllib.request.urlopen(u, timeout=6) as r:
                            return json.loads(r.read().decode()).get("ip", "")
                    ip = await asyncio.to_thread(fetch)
                    if ip:
                        state.wan = {"ip": ip, "mode": "auto"}
                        break
                except Exception:  # noqa: BLE001
                    continue
        await asyncio.sleep(60 if state.wan.get("ip") else 20)


# ---------- System (real CPU/MEM from the Windows collector) ----------

class SystemReport(BaseModel):
    hostname: str = ""
    cpuPercent: float = 0
    memPercent: float = 0
    memTotalGb: float = 0
    wanIP: str = ""


@router.post("/system/report")
def system_report(req: SystemReport):
    state.system = {
        "hostname": req.hostname, "cpuPercent": round(req.cpuPercent, 1),
        "memPercent": round(req.memPercent, 1), "memTotalGb": round(req.memTotalGb, 1),
        "ts": time.time(),
    }
    return {"ok": True}


@router.get("/system")
def get_system():
    s = dict(state.system)
    age = int(time.time() - s.get("ts", 0)) if s else 0
    s["online"] = bool(s) and age < 10
    s["lastSeenAge"] = age  # seconds since last collector heartbeat (aging UI)
    return s


# ---------- PTR hostnames (reverse DNS with server-side cache) ----------

@router.get("/resolve")
def resolve_ptrs(ips: str):
    from .. import ptr
    wanted = [ip for ip in ips.split(",") if ip.strip()]
    return ptr.resolve(wanted)


# ---------- LAN devices (real ARP discovery from the Windows collector) ----------

class DeviceItem(BaseModel):
    ip: str
    mac: str = ""
    vendor: str = ""


class DeviceReport(BaseModel):
    devices: list[DeviceItem]


@router.post("/devices/report")
def devices_report(req: DeviceReport):
    now = time.time()
    for d in req.devices:
        if d.ip not in state.devices:
            # R6: never seen before — new device on the LAN
            state.add_alert(
                "new-device",
                f"new LAN device: {d.ip}" + (f" ({d.vendor})" if d.vendor else ""),
                "medium",
            )
        state.devices[d.ip] = {
            "ip": d.ip, "mac": d.mac, "vendor": d.vendor or "",
            "lastSeen": now,
            "firstSeen": state.devices.get(d.ip, {}).get("firstSeen", now),
        }
        # live hub event so the right-panel Devices tab has real data
        state.hub.publish({"kind": "device", "device": {
            "id": d.ip, "name": d.vendor or d.mac or d.ip, "ip": d.ip, "ts": now,
        }})
    # prune devices not seen for 10 minutes
    state.devices = {ip: d for ip, d in state.devices.items() if now - d["lastSeen"] < 600}
    return {"ok": True, "count": len(state.devices)}


@router.get("/devices")
def get_devices():
    now = time.time()
    out = []
    for d in sorted(state.devices.values(), key=lambda x: -x["lastSeen"]):
        out.append({
            **d,
            "online": (now - d["lastSeen"]) < 120,
            "new": (now - d.get("firstSeen", 0)) < 600,
        })
    return {"devices": out, "count": len(out)}


@router.get("/alerts")
def get_alerts():
    """R6 system alerts: new devices, first-use ports (latest first)."""
    return {"alerts": list(state.alerts)[::-1]}


# ---------- data retention (QoL) ----------

@router.get("/retention")
def get_retention():
    return state.retention


@router.post("/retention")
def set_retention(days: int = 0):
    from .. import db
    if days < 0 or days > 365:
        return {"ok": False, "error": "days must be 0-365 (0 = keep forever)"}
    if days == 0:
        state.retention = {"days": 0, "mode": "none", "lastPrune": 0.0}
        return {"ok": True, **state.retention}
    res = db.set_retention(days)
    state.retention = {"days": days, "mode": res.get("mode", "delete"), "lastPrune": 0.0}
    return {"ok": True, **state.retention}