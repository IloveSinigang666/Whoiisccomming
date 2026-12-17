"""TimescaleDB access for historical queries.
Gracefully degrades: history endpoint returns 503 if the DB is not configured
or unreachable (e.g. running without docker)."""
import os
from typing import Any, Optional

from . import intel as _intel

DSN = os.environ.get("TIMESCALE_DSN", "")
_pool: Optional[Any] = None


def get_pool():
    global _pool
    if not DSN:
        return None
    if _pool is None:
        import psycopg_pool  # lazy import
        _pool = psycopg_pool.ConnectionPool(DSN, min_size=1, max_size=4, open=True)
    return _pool


def history(minutes: int = 60, bucket: str = "1 minute") -> list[dict]:
    """Per-bucket aggregates for the traffic chart / reports."""
    pool = get_pool()
    if pool is None:
        raise RuntimeError("TIMESCALE_DSN not configured")
    sql = """
        SELECT time_bucket(%(bucket)s, ts) AS t,
               count(*)                    AS flows,
               count(*) FILTER (WHERE flow_type = 'attack')  AS attacks,
               count(*) FILTER (WHERE flow_type = 'susp')    AS susp,
               COALESCE(sum(vol), 0)       AS bytes
        FROM flows
        WHERE ts > now() - (%(minutes)s * INTERVAL '1 minute')
        GROUP BY t
        ORDER BY t
    """
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, {"bucket": bucket, "minutes": minutes})
            cols = [d.name for d in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]


def top_sources(minutes: int = 60, limit: int = 10) -> list[dict]:
    pool = get_pool()
    if pool is None:
        raise RuntimeError("TIMESCALE_DSN not configured")
    sql = """
        SELECT src_country, count(*) AS events, COALESCE(sum(vol),0) AS bytes
        FROM flows
        WHERE ts > now() - (%(minutes)s * INTERVAL '1 minute')
          AND flow_type IN ('attack', 'susp')
        GROUP BY src_country
        ORDER BY events DESC
        LIMIT %(limit)s
    """
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, {"minutes": minutes, "limit": limit})
            cols = [d.name for d in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]


def traffic_summary() -> dict:
    """24h totals: bytes, threat flows, distinct countries, threat-alert count."""
    pool = get_pool()
    if pool is None:
        raise RuntimeError("TIMESCALE_DSN not configured")
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT COALESCE(sum(vol), 0) AS bytes,
                       count(DISTINCT src_country) AS countries
                FROM flows
                WHERE ts > now() - INTERVAL '24 hours'
            """)
            row = cur.fetchone()
            cur.execute("""
                SELECT count(*) FROM threats
                WHERE ts > now() - INTERVAL '24 hours'
            """)
            threats = cur.fetchone()[0]
            return {"bytes": int(row[0] or 0), "countries": int(row[1] or 0), "threats": int(threats or 0)}


def attack_aggregates(minutes: int = 1440) -> dict:
    """Global DDoS panel aggregates: today count, top targeted ports, countries."""
    pool = get_pool()
    if pool is None:
        raise RuntimeError("TIMESCALE_DSN not configured")
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT count(*) FROM flows
                WHERE dir = 'in' AND flow_type IN ('attack', 'susp')
                  AND ts > now() - INTERVAL '24 hours'
            """)
            today = cur.fetchone()[0]
            cur.execute("""
                SELECT dst_port, count(*) AS events
                FROM flows
                WHERE dir = 'in' AND flow_type IN ('attack', 'susp')
                  AND ts > now() - INTERVAL '24 hours'
                GROUP BY dst_port ORDER BY events DESC LIMIT 8
            """)
            ports = [{"port": r[0], "events": int(r[1])} for r in cur.fetchall()]
            cur.execute("""
                SELECT src_country, count(*) AS events
                FROM flows
                WHERE dir = 'in' AND flow_type IN ('attack', 'susp')
                  AND ts > now() - INTERVAL '24 hours' AND src_country <> 'XX'
                GROUP BY src_country ORDER BY events DESC LIMIT 8
            """)
            countries = [{"src_country": r[0], "events": int(r[1])} for r in cur.fetchall()]
            return {"today": int(today or 0), "topPorts": ports, "topCountries": countries}


def flow_count() -> int:
    pool = get_pool()
    if pool is None:
        raise RuntimeError("TIMESCALE_DSN not configured")
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM flows")
            return int(cur.fetchone()[0])


def threat_count_today() -> int:
    pool = get_pool()
    if pool is None:
        raise RuntimeError("TIMESCALE_DSN not configured")
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM threats WHERE ts > now() - INTERVAL '24 hours'")
            return int(cur.fetchone()[0])


def threat_kind_count_today(kind: str) -> int:
    pool = get_pool()
    if pool is None:
        return 0
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT count(*) FROM threats
                WHERE kind = %s AND ts > now() - INTERVAL '24 hours'
            """, (kind,))
            return int(cur.fetchone()[0])


def protocols(minutes: int = 60) -> list[dict]:
    pool = get_pool()
    if pool is None:
        raise RuntimeError("TIMESCALE_DSN not configured")
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT COALESCE(proto, 'tcp') AS proto, count(*) AS flows,
                       COALESCE(sum(vol), 0) AS bytes
                FROM flows
                WHERE ts > now() - (%(minutes)s * INTERVAL '1 minute')
                GROUP BY proto ORDER BY flows DESC
            """, {"minutes": minutes})
            return [{"proto": r[0], "flows": int(r[1]), "bytes": int(r[2] or 0)}
                    for r in cur.fetchall()]


def ip_relationship(ip: str) -> dict:
    """All stored traffic between this host and the given IP."""
    pool = get_pool()
    if pool is None:
        raise RuntimeError("TIMESCALE_DSN not configured")
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT COALESCE(sum(vol), 0), count(*), min(ts), max(ts)
                FROM flows WHERE src_ip = %(ip)s
            """, {"ip": ip})
            row = cur.fetchone()
            cur.execute("""
                SELECT dir, count(*), COALESCE(sum(vol), 0)
                FROM flows WHERE src_ip = %(ip)s GROUP BY dir
            """, {"ip": ip})
            by_dir = {r[0]: {"flows": int(r[1]), "bytes": int(r[2])} for r in cur.fetchall()}
            cur.execute("""
                SELECT dst_port, count(*) AS n, COALESCE(sum(vol), 0) AS b
                FROM flows WHERE src_ip = %(ip)s
                GROUP BY dst_port ORDER BY b DESC LIMIT 8
            """, {"ip": ip})
            ports = [{"port": int(r[0]), "events": int(r[1]), "bytes": int(r[2])}
                     for r in cur.fetchall()]
            return {
                "flows": int(row[1]), "bytes": int(row[0] or 0),
                "firstSeen": row[2].isoformat() if row[2] else None,
                "lastSeen": row[3].isoformat() if row[3] else None,
                "byDir": by_dir, "topPorts": ports,
            }


def ip_bytes_24h(ip: str) -> int:
    pool = get_pool()
    if pool is None:
        return 0
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT COALESCE(sum(vol), 0) FROM flows
                WHERE src_ip = %(ip)s AND ts > now() - INTERVAL '24 hours'
            """, {"ip": ip})
            return int(cur.fetchone()[0] or 0)


# ---- monitored servers persistence ----

def save_server(ip: str, name: str) -> None:
    pool = get_pool()
    if pool is None:
        return
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO servers (ip, name, added) VALUES (%s, %s, now())
                ON CONFLICT (ip) DO UPDATE SET name = EXCLUDED.name
            """, (ip, name))


def delete_server(ip: str) -> None:
    pool = get_pool()
    if pool is None:
        return
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM servers WHERE ip = %s", (ip,))


def load_servers() -> list[dict]:
    pool = get_pool()
    if pool is None:
        return []
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT ip, name FROM servers")
            return [{"ip": r[0], "name": r[1]} for r in cur.fetchall()]


def replay_flows(minutes: int = 60, limit: int = 3000) -> list[dict]:
    """R5 time-travel: chronological geo-resolved flows for map replay."""
    pool = get_pool()
    if pool is None:
        raise RuntimeError("TIMESCALE_DSN not configured")
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT ts, src_ip, src_country, dst_port, vol, flow_type,
                       lat, lon, source, dir
                FROM flows
                WHERE ts > now() - (%(minutes)s * INTERVAL '1 minute')
                  AND lat IS NOT NULL AND lat != 0
                ORDER BY ts ASC
                LIMIT %(limit)s
            """, {"minutes": minutes, "limit": limit})
            cols = [d.name for d in cur.description]
            rows = [dict(zip(cols, r)) for r in cur.fetchall()]
            out = []
            for r in rows:
                out.append({
                    "id": "r-%.0f-%s" % (r["ts"].timestamp(), r["src_ip"]),
                    "src": r["src_ip"],
                    "srcCountry": r["src_country"] or "XX",
                    "port": int(r["dst_port"] or 0),
                    "vol": int(r["vol"] or 0),
                    "type": r["flow_type"] or "normal",
                    "ts": r["ts"].timestamp(),
                    "lat": r["lat"], "lon": r["lon"],
                    "source": r["source"] or "agent",
                    "dir": r["dir"] or "in",
                })
            return out


def watchlist_stats(ips: list) -> list[dict]:
    """R11: per-IP 24h stats for pinned watchlist IPs."""
    pool = get_pool()
    if pool is None or not ips:
        return []
    marks = ", ".join(["%s"] * len(ips))
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT src_ip, count(*) AS flows, COALESCE(sum(vol), 0) AS bytes,
                       max(ts) AS last
                FROM flows
                WHERE src_ip = ANY(%(ips)s) AND ts > now() - INTERVAL '24 hours'
                GROUP BY src_ip
            """, {"ips": ips})
            rows = {r[0]: r for r in cur.fetchall()}
    out = []
    for ip in ips:
        r = rows.get(ip)
        out.append({
            "ip": ip,
            "flows": int(r[1]) if r else 0,
            "bytes": int(r[2] or 0) if r else 0,
            "lastSeen": r[3].isoformat() if r else None,
            "knownBad": _intel.known_bad(ip),
        })
    return out


def recent_threats(limit: int = 50, kind: str = "") -> list[dict]:
    pool = get_pool()
    if pool is None:
        raise RuntimeError("TIMESCALE_DSN not configured")
    sql = """
        SELECT ts, kind, severity, src, src_country, descr
        FROM threats
        WHERE (%(kind)s = '' OR kind = %(kind)s)
        ORDER BY ts DESC
        LIMIT %(limit)s
    """
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, {"kind": kind, "limit": limit})
            cols = [d.name for d in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]


# ---- firewall persistence (Phase 6: rules survive API restarts) ----

def save_firewall_rule(ip: str, action: str) -> None:
    pool = get_pool()
    if pool is None:
        return
    with pool.connection() as conn:
        with conn.cursor() as cur:
            if action == "allow":
                cur.execute("DELETE FROM firewall_rules WHERE ip = %s", (ip,))
            else:
                cur.execute(
                    """INSERT INTO firewall_rules (ip, action, ts)
                       VALUES (%s, %s, now())
                       ON CONFLICT (ip) DO UPDATE SET action = EXCLUDED.action, ts = now()""",
                    (ip, action),
                )


def load_firewall_rules() -> list[dict]:
    pool = get_pool()
    if pool is None:
        return []
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT ip, action FROM firewall_rules")
            return [{"ip": r[0], "action": r[1]} for r in cur.fetchall()]


# ---------- data retention (QoL: configurable flow/threat retention) ----------

def set_retention(days: int) -> dict:
    """Apply a retention policy on flows+threats. Prefers Timescale policies;
    falls back to periodic DELETE (handled by the api stats loop)."""
    if days <= 0:
        return {"mode": "none"}
    pool = get_pool()
    mode = "delete"
    if pool is not None:
        try:
            with pool.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT remove_retention_policy('flows', TRUE)")
                    cur.execute("SELECT remove_retention_policy('threats', TRUE)")
                    cur.execute("SELECT add_retention_policy('flows', INTERVAL '%d days', if_not_exists => TRUE)" % days)
                    cur.execute("SELECT add_retention_policy('threats', INTERVAL '%d days', if_not_exists => TRUE)" % days)
            mode = "policy"
        except Exception:
            mode = "delete"  # community image w/o license for policies
    return {"days": days, "mode": mode}


def prune_older_than(days: int) -> int:
    """Manual prune used when timescaledb retention policies are unavailable."""
    pool = get_pool()
    if pool is None or days <= 0:
        return 0
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM flows WHERE ts < now() - (%s * INTERVAL '1 day')", (days,))
            n1 = cur.rowcount
            cur.execute("DELETE FROM threats WHERE ts < now() - (%s * INTERVAL '1 day')", (days,))
            n2 = cur.rowcount
    return n1 + n2


# ---------- 7-day hourly baseline (anomaly context) ----------

def hourly_baseline() -> dict:
    """Average bytes per hour-of-day over the last 7 days + the last full hour.
    Overview uses this to say 'unusual for this hour'."""
    pool = get_pool()
    if pool is None:
        raise RuntimeError("TIMESCALE_DSN not configured")
    sql = """
        WITH per_hour AS (
            SELECT EXTRACT(hour FROM ts) AS h, COALESCE(sum(vol), 0) AS b
            FROM flows
            WHERE ts > now() - INTERVAL '7 days'
            GROUP BY 1
        ),
        last_hour AS (
            SELECT COALESCE(sum(vol), 0) AS b
            FROM flows
            WHERE ts > now() - INTERVAL '1 hour'
        )
        SELECT (SELECT COALESCE(avg(b), 0) FROM per_hour) AS avg_hour_bytes,
               (SELECT b FROM last_hour) AS last_hour_bytes
    """
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            row = cur.fetchone()
            cols = [d.name for d in cur.description]
            return dict(zip(cols, row))