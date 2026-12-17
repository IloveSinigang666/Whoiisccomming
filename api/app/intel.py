"""Threat-intelligence: known-attacker IP lists, keyless, refreshed daily.
(Python port of the ingestion intel loader — used by the IP Intel card.)"""

import ipaddress
import time

_from_urls = [
    ("https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", "FireHOL level-1"),
    ("https://www.dshield.org/block.txt", "DShield top-20"),
]

_cache: list = []  # of ipaddress.IPv4Network / IPv6Network
_loaded_at: float = 0.0
_source: str = ""


def known_bad(ip_str: str) -> bool:
    _refresh()
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    # LAN/private space is never "known bad" — FireHOL level-1 includes bogon
    # ranges, which would brand the user's own router an attacker.
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_unspecified:
        return False
    for net in _cache:
        if addr in net:
            return True
    return False


def stats() -> tuple[int, str]:
    _refresh()
    return len(_cache), _source


def _refresh() -> None:
    global _cache, _loaded_at, _source
    if _cache and time.time() - _loaded_at < 12 * 3600:
        return
    nets: list[ipaddress.IPNetwork] = []
    for url, name in _from_urls:
        try:
            import urllib.request
            req = urllib.request.Request(url, headers={"User-Agent": "whoiscomming/1.0"})
            with urllib.request.urlopen(req, timeout=15) as r:
                body = r.read().decode("utf-8", "ignore")
            for line in body.splitlines():
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("Start"):
                    continue
                parts = line.split()
                try:
                    if "/" in parts[0]:
                        nets.append(ipaddress.ip_network(parts[0], strict=False))
                    elif len(parts) >= 3:
                        # DShield: start end mask
                        nets.append(ipaddress.ip_network(f"{parts[0]}/{parts[2]}", strict=False))
                    else:
                        nets.append(ipaddress.ip_network(f"{parts[0]}/32", strict=False))
                except (ValueError, IndexError):
                    continue
            _source = (_source + " + " + name) if _source else name
        except Exception as e:  # noqa: BLE001
            print(f"[intel] {name} unavailable: {e}")
    if nets:
        _cache = nets
        _loaded_at = time.time()
        print(f"[intel] loaded {len(nets)} known-bad entries ({_source})")
