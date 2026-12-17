"""Reverse-DNS (PTR) resolution with cache.

Frontend asks GET /api/resolve?ips=a,b,c — unknown IPs resolve async in a
thread pool (never blocks the event loop), results cache 1h (max 5000 IPs).
Private IPs resolve via local gethostbyaddr (usually the router's lease name).
"""
import asyncio
import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from functools import partial

_pool = ThreadPoolExecutor(max_workers=8)
_cache: dict[str, tuple[float, str]] = {}  # ip -> (expires, hostname)
_pending: set[str] = set()
_listeners: set[asyncio.Event] = set()
TTL = 3600


def _lookup(ip: str) -> str:
    # 1) local resolver (works on LAN lease names via the router)
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        pass
    # 2) direct PTR query against public resolvers (container DNS often
    # can't reverse external IPs; dnspython talks to 1.1.1.1/8.8.8.8 directly)
    try:
        import dns.resolver  # type: ignore
        name = ipaddress_to_arpa(ip)
        for ns in ("1.1.1.1", "8.8.8.8"):
            try:
                q = dns.resolver.Resolver(configure=False)
                q.nameservers = [ns]
                q.lifetime = 3.0
                ans = q.resolve(name, "PTR")
                return str(ans[0]).rstrip(".")
            except Exception:
                continue
    except ImportError:
        pass
    return ""


def ipaddress_to_arpa(ip: str) -> str:
    try:
        return ipaddress.ip_address(ip).reverse_pointer
    except ValueError:
        return ""


def _primed(ip: str) -> bool:
    e = _cache.get(ip)
    return bool(e and e[0] > time.time())


def _queue(ip: str) -> bool:
    """Returns True when a fresh result is already in cache."""
    if _primed(ip):
        return True
    if ip in _pending:
        return False
    if len(_cache) > 5000:
        _cache.clear()
    _pending.add(ip)
    try:
        fut = _pool.submit(_lookup, ip)
    except Exception:
        _pending.discard(ip)
        return False

    def _done(f, ip=ip):
        try:
            host = f.result() or ""
        except Exception:
            host = ""
        _cache[ip] = (time.time() + TTL, host)
        _pending.discard(ip)

    fut.add_done_callback(_done)
    return False


def resolve(ips: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for ip in ips[:200]:
        ip = ip.strip()
        if not ip:
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        hit = _cache.get(ip)
        if hit and hit[0] > time.time():
            out[ip] = hit[1]
            continue
        if _queue(ip):
            hit = _cache.get(ip)
            if hit:
                out[ip] = hit[1]
    return out
