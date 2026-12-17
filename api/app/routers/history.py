from fastapi import APIRouter, HTTPException

from .. import db

router = APIRouter(prefix="/api", tags=["history"])


@router.get("/history")
def history(minutes: int = 60, bucket: str = "1 minute"):
    """Time-bucketed aggregates from TimescaleDB (Phase 2).
    503 when the DB isn't configured/running."""
    try:
        return {"minutes": minutes, "buckets": db.history(minutes, bucket)}
    except RuntimeError as e:
        raise HTTPException(503, str(e))
    except Exception as e:  # noqa: BLE001
        raise HTTPException(503, f"database unavailable: {e}")


@router.get("/history/top-sources")
def top_sources(minutes: int = 60, limit: int = 10):
    """Most active suspicious/attack source countries over a window."""
    try:
        return {"minutes": minutes, "sources": db.top_sources(minutes, limit)}
    except RuntimeError as e:
        raise HTTPException(503, str(e))
    except Exception as e:  # noqa: BLE001
        raise HTTPException(503, f"database unavailable: {e}")


@router.get("/threats/recent")
def recent_threats(limit: int = 50, kind: str = ""):
    """Detection-engine alerts from TimescaleDB (Phase 4)."""
    try:
        return {"threats": db.recent_threats(limit, kind)}
    except RuntimeError as e:
        raise HTTPException(503, str(e))
    except Exception as e:  # noqa: BLE001
        raise HTTPException(503, f"database unavailable: {e}")


@router.get("/report/daily.csv")
def daily_csv():
    """One-click daily report: 24H hourly buckets + top sources + threats."""
    import csv
    import io
    from datetime import timedelta

    buf = io.StringIO()
    w = csv.writer(buf)
    now = None
    try:
        buckets = db.history(1440, "1 hour")
        w.writerow(["# Who is comming - daily traffic report (UTC)"])
        w.writerow(["hour_utc", "flows", "attacks", "suspicious", "bytes"])
        for b in buckets:
            t = b["t"]
            if isinstance(t, str):
                w.writerow([t, b["flows"], b["attacks"], b["susp"], b["bytes"]])
            else:  # datetime
                w.writerow([t.isoformat(), b["flows"], b["attacks"], b["susp"], b["bytes"]])
        w.writerow([])
        w.writerow(["top_sources_country", "events", "bytes"])
        for s in db.top_sources(1440, 10):
            w.writerow([s.get("src_country"), s.get("events"), s.get("bytes")])
        w.writerow([])
        w.writerow(["threat_time", "kind", "severity", "src", "country", "description"])
        for t in db.recent_threats(100):
            w.writerow([t.get("ts"), t.get("kind"), t.get("severity"), t.get("src"), t.get("src_country"), t.get("descr")])
    except Exception as e:  # noqa: BLE001
        w.writerow(["error", str(e)])
    from fastapi import Response
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=whoiscomming-daily.csv"},
    )


@router.get("/protocols")
def protocols(minutes: int = 60):
    """Protocol split (R8) — TCP/UDP/other shares over a window."""
    try:
        return {"minutes": minutes, "protocols": db.protocols(minutes)}
    except RuntimeError as e:
        raise HTTPException(503, str(e))
    except Exception as e:  # noqa: BLE001
        raise HTTPException(503, f"database unavailable: {e}")


@router.get("/replay")
def replay(minutes: int = 60, limit: int = 3000):
    """R5 time-travel: chronological geo-resolved flows for map replay."""
    try:
        return {"flows": db.replay_flows(minutes, limit)}
    except RuntimeError as e:
        raise HTTPException(503, str(e))
    except Exception as e:  # noqa: BLE001
        raise HTTPException(503, f"database unavailable: {e}")
