"""Country/GeoIP lookup.

Priority:
  1. MaxMind GeoLite2 (mmdb) if present at ./data/GeoLite2-Country.mmdb
     -> download free: https://www.maxmind.com/en/geolite-registration
  2. Static bundled table (dev fallback, same as the sim)
"""
import os

_DB_PATH = os.environ.get("GEO_DB", os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "GeoLite2-Country.mmdb"))
_reader = None
_tried = False

COUNTRIES: dict[str, tuple[float, float]] = {
    "US": (37.09, -95.71), "CN": (35.86, 104.19), "JP": (36.20, 138.25),
    "RU": (61.52, 105.31), "DE": (51.16, 10.45), "SG": (1.35, 103.81),
    "AU": (-25.27, 133.77), "GB": (55.37, -3.43), "KR": (35.90, 127.76),
    "IN": (20.59, 78.96), "BR": (-14.23, -51.92), "VN": (14.05, 108.27),
    "NL": (52.13, 5.29), "CA": (56.13, -106.34),
}


def _get_reader():
    global _reader, _tried
    if not _tried and os.path.exists(_DB_PATH):
        try:
            import maxminddb
            _reader = maxminddb.open_database(_DB_PATH)
            print(f"[geo] loaded GeoLite2: {_DB_PATH}")
        except Exception as e:  # noqa: BLE001
            print(f"[geo] failed to load GeoLite2 ({e}) — using static table")
    _tried = True
    return _reader


def lookup_country(ip: str) -> str:
    r = _get_reader()
    if r is not None:
        try:
            rec = r.get(ip)
            code = (rec or {}).get("country", {}).get("iso_code")
            if code:
                return code
        except Exception:  # noqa: BLE001
            pass
    # dev fallback: static pick (keeps the sim interesting without the DB)
    import random
    return random.choice(list(COUNTRIES.keys()))


def lookup_coords(code: str) -> tuple[float, float]:
    lat, lon = COUNTRIES.get(code, (0.0, 0.0))
    import random
    return lat + (random.random() - 0.5) * 8, lon + (random.random() - 0.5) * 8
