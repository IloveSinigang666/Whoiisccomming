from fastapi import APIRouter

from ..state import state

router = APIRouter(prefix="/api", tags=["flows"])


@router.get("/flows/recent")
def recent_flows(limit: int = 100):
    return list(state.recent)[-limit:]


@router.get("/stats")
def stats():
    return state.stats
