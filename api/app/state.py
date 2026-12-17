"""In-memory state: flows ring buffer, firewall rules, stats, subscriber hub."""
import ipaddress
import time
import uuid
from collections import deque
from dataclasses import dataclass, field, asdict
from typing import AsyncIterator, Optional

MAX_RECENT = 500


@dataclass
class Flow:
    id: str
    src: str
    srcCountry: str
    port: int
    vol: int
    type: str  # normal | susp | attack
    ts: float
    lat: float
    lon: float
    source: str = "agent"
    dir: str = "in"
    sensor: str = ""
    knownBad: bool = False
    probe: bool = False
    proto: str = "tcp"
    isp: str = ""
    asn: str = ""
    proc: str = ""
    domain: str = ""
    pkts: int = 0  # real packet count in the export window (0 = unknown)
    rttMs: float = -1.0  # real measured RTT (ICMP), -1 = unknown
    geoPlausible: bool | None = None  # None = unknown; False = claimed geo violates measured RTT
    geoConfidence: str = ""  # high | med | low — consensus between geo providers ("low" = approximate)
    geoSource: str = ""  # geofeed | rdns-pop — authoritative position refinement

    def dict(self) -> dict:
        return asdict(self)


@dataclass
class Threat:
    id: str
    kind: str
    desc: str
    severity: str
    src: str          # remote endpoint; for dir=out this is the DESTINATION
    srcCountry: str
    ts: float
    dir: str = ""     # "out" = traffic your host sent (Src = destination)
    host: str = ""    # your public IP at alert time (filled when known)

    def dict(self) -> dict:
        return asdict(self)


@dataclass
class FirewallRule:
    ip: str
    action: str  # blocked | blocked24 | ratelimit | allowed
    ts: float = field(default_factory=time.time)
    expires: float = 0.0  # 0 = permanent; >0 = unix deadline (TTL rules)


class Hub:
    """Fan-out for WebSocket subscribers."""

    def __init__(self) -> None:
        self._subs: set = set()

    async def subscribe(self) -> AsyncIterator[dict]:
        import asyncio
        q: asyncio.Queue = asyncio.Queue(maxsize=256)
        self._subs.add(q)
        try:
            while True:
                msg = await q.get()
                yield msg
        finally:
            self._subs.discard(q)

    def publish(self, msg: dict) -> None:
        for q in list(self._subs):
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                # slow consumer (burst + throttled tab): drop the OLDEST
                # message but keep the subscription alive — evicting it
                # permanently froze dashboards mid-burst (no reconnect,
                # rate stuck red until page refresh)
                try:
                    q.get_nowait()
                    q.put_nowait(msg)
                except Exception:
                    self._subs.discard(q)
            except Exception:
                self._subs.discard(q)

    @property
    def count(self) -> int:
        return len(self._subs)


class State:
    def __init__(self) -> None:
        self.recent: deque = deque(maxlen=MAX_RECENT)
        self.hub = Hub()
        # firewall
        self.rules: dict[str, FirewallRule] = {}
        self.stats = {
            "activeFlows": 0, "flowTrend": "—", "trafficGb": 0,
            "threats": 0, "countries": 0,
        }
        self._seen_countries: set[str] = set()
        # real system / devices / wan (Phase A/B)
        self.system: dict = {}
        self.devices: dict[str, dict] = {}
        self.wan: dict = {"ip": "", "mode": "detecting"}
        # manual home geo (Settings → precise location), drives RTT plausibility
        self.homeGeo: dict = {}
        # latest measured RTT per remote IP (any source) — lets the physics
        # check flag flows that don't carry rttMs themselves (e.g. eBPF agent)
        self.rttByIp: dict = {}
        # deep inspect (user-approved ICMP probe bursts): queue depth 1 (LIFO),
        # results keyed by IP with a TTL
        self.deepQueue: str | None = None
        self.deepResults: dict = {}
        # data retention config (QoL): days + how it's enforced
        self.retention: dict = {"days": 0, "mode": "none", "lastPrune": 0.0}
        self.servers: dict[str, dict] = {}
        self.quarantine: bool = False
        # R6 alerts ring buffer + first-seen port memory
        self.alerts: deque = deque(maxlen=100)
        self.seenPorts: set = set()

    def add_alert(self, kind: str, msg: str, severity: str = "low") -> dict:
        a = {"kind": kind, "msg": msg, "severity": severity, "ts": time.time()}
        self.alerts.append(a)
        self.hub.publish({"kind": "alert", "alert": a})
        return a

    # ---- firewall ----
    def blocked_ips(self) -> set[str]:
        return {r.ip for r in self.rules.values() if r.action == "blocked"}

    def blocked_subnets(self) -> list:
        return [ipaddress.ip_network(f"{r.ip.split('.')[0]}.{r.ip.split('.')[1]}.{r.ip.split('.')[2]}.0/24")
                for r in self.rules.values() if r.action == "blocked24"]

    def ratelimited(self) -> set[str]:
        return {r.ip for r in self.rules.values() if r.action == "ratelimit"}

    def is_blocked(self, ip: str) -> bool:
        if ip in self.blocked_ips():
            return True
        try:
            addr = ipaddress.ip_address(ip)
            return any(addr in net for net in self.blocked_subnets())
        except ValueError:
            return False

    # ---- flows ----
    def add_flow(self, flow: Flow) -> None:
        self.recent.append(flow)
        if flow.srcCountry and flow.srcCountry != "XX":
            self._seen_countries.add(flow.srcCountry)
        self.stats["countries"] = max(self.stats["countries"], len(self._seen_countries))
        if flow.type in ("susp", "attack"):
            self.stats["threats"] += 1

        # R6: first-use-of-port alerts (outbound, real sensors only)
        if flow.dir == "out" and flow.source in ("agent", "agent-win") and flow.port > 0:
            key = f"{flow.src}|{flow.port}|out"
            if key not in self.seenPorts:
                self.seenPorts.add(key)
                if len(self.seenPorts) > 5000:
                    self.seenPorts.clear()
                self.add_alert(
                    "new-port",
                    f"first outbound connection to port {flow.port} ({flow.src})",
                    "low",
                )

        self.hub.publish({"kind": "flow", "flow": flow.dict()})

    # ---- deep inspect (user-approved ICMP probe bursts) ----
    def request_deep_inspect(self, ip: str) -> tuple[bool, str]:
        """Queue depth 1 (latest request wins), 1 run per IP per 5 min."""
        import time as _t
        if self.deepResults.get(ip, {}).get("at", 0) and _t.time() - self.deepResults[ip]["at"] < 300:
            return False, "this IP was probed in the last 5 minutes"
        self.deepQueue = ip
        return True, "queued — the collector picks it up within ~2 s"

    def pop_deep_inspect(self) -> str | None:
        q, self.deepQueue = self.deepQueue, None
        return q

    def store_deep_result(self, res: dict) -> None:
        import time as _t
        res["at"] = _t.time()
        self.deepResults[res["ip"]] = res
        # prune results older than 15 min
        now = _t.time()
        for k in [k for k, v in self.deepResults.items() if now - v.get("at", 0) > 900]:
            del self.deepResults[k]
        self.hub.publish({"kind": "deepInspect", "deepInspect": res})

    def get_deep_result(self, ip: str) -> dict | None:
        r = self.deepResults.get(ip)
        return dict(r) if r else None

    def claimed_geo_for(self, ip: str) -> tuple[float, float]:
        """The geo DB's claimed position for an IP, from the most recent flow."""
        for f in reversed(self.recent):
            if f.src == ip and f.lat and f.lon:
                return f.lat, f.lon
        return 0.0, 0.0

    def active_by_source(self, window_s: int = 60) -> dict:
        """Distinct (src, port) pairs seen in the last window, split by source."""
        now = time.time()
        out: dict[str, set] = {}
        for f in self.recent:
            if now - f.ts <= window_s:
                out.setdefault(f.source, set()).add((f.src, f.port))
        return {src: {"activeFlows": len(s)} for src, s in out.items()}

    def snapshot_flows(self) -> list[dict]:
        return [f.dict() for f in list(self.recent)[-100:]]

    def publish_threat(self, threat: Threat) -> None:
        self.stats["threats"] += 1
        self.hub.publish({"kind": "threat", "threat": threat.dict()})

    def firewall_snapshot(self) -> dict:
        now = time.time()
        # TTL expiry: drop dead rules lazily so the agent's rulesync never
        # sees (and never enforces) an expired block
        dead = [ip for ip, r in self.rules.items() if r.expires and r.expires <= now]
        for ip in dead:
            self.rules.pop(ip, None)
        return {
            "rules": [
                {"ip": r.ip, "action": r.action, "ts": r.ts, "expires": r.expires or None}
                for r in self.rules.values()
            ],
            "quarantine": self.quarantine,
        }


state = State()

def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in km (standard haversine, R = 6371 km)."""
    import math
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = p2 - p1
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 6371.0 * 2 * math.asin(math.sqrt(a))

def annotate_geo_plausibility(f: Flow) -> None:
    """Constraint-based geolocation (CBG-style), simplified to one vantage:
    light in fiber ≈ 200,000 km/s ⇒ min plausible RTT_ms ≈ distance_km / 100,
    with a ×1.6 routing-detour tolerance. If the geo DB's claimed location is
    farther from home than the MEASURED RTT allows, the claim is provably
    false (e.g. 1.1.1.1 'Brisbane' at 12 ms RTT) — flag it, never re-invent it.
    Uses the latest RTT seen for this IP from ANY source (the eBPF agent's
    flows carry no rttMs of their own; the Windows collector measures the same
    remote). Unknown RTT or no home geo ⇒ left as None (rendered normal)."""
    try:
        import time as _t
        known = state.rttByIp.get(f.src)
        if known and _t.time() - known[1] > 600:
            known = None  # measurements go stale — never flag on old data
        rtt = f.rttMs if (f.rttMs and f.rttMs > 0) else (known[0] if known else -1)
        if not (rtt and rtt > 0 and f.lat and f.lon):
            return
        if f.rttMs and f.rttMs > 0:
            state.rttByIp[f.src] = (f.rttMs, _t.time())
        elif len(state.rttByIp) > 5000:
            state.rttByIp.clear()
        home = state.homeGeo or state.wan
        if not (home.get("lat") and home.get("lon")):
            return
        dist_km = haversine_km(float(home["lat"]), float(home["lon"]), f.lat, f.lon)
        f.geoPlausible = dist_km <= rtt * 100.0 * 1.6
    except Exception:  # noqa: BLE001
        pass


def new_id() -> str:
    return uuid.uuid4().hex[:12]
