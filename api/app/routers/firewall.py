from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from ..state import state

router = APIRouter(prefix="/api/firewall", tags=["firewall"])


class FirewallReq(BaseModel):
    action: str  # block | block24 | ratelimit | allow
    ip: str
    note: str = ""
    ttl: int = 0  # optional minutes; 0 = permanent


class QuarantineReq(BaseModel):
    on: bool


@router.get("")
def list_rules():
    return state.firewall_snapshot()


@router.post("")
def apply_rule(req: FirewallReq):
    valid = {"block", "block24", "ratelimit", "allow"}
    if req.action not in valid:
        raise HTTPException(400, f"action must be one of {valid}")
    if req.action == "allow":
        state.rules.pop(req.ip, None)
    else:
        from ..state import FirewallRule
        import time
        expires = (time.time() + req.ttl * 60) if req.ttl and req.ttl > 0 else 0.0
        state.rules[req.ip] = FirewallRule(ip=req.ip, action=req.action, ts=time.time(), expires=expires)
        if expires:
            state.add_alert("firewall", f"{req.action} {req.ip} for {req.ttl}m (auto-expires)", "low")
    # persist best-effort (no-op without TimescaleDB)
    try:
        from .. import db
        db.save_firewall_rule(req.ip, req.action)
    except Exception:  # noqa: BLE001
        pass
    state.hub.publish({"kind": "firewall", "firewall": state.firewall_snapshot()})
    return {"ok": True, "ip": req.ip, "action": req.action}


@router.delete("/{ip}")
def remove_rule(ip: str):
    removed = state.rules.pop(ip, None)
    try:
        from .. import db
        db.save_firewall_rule(ip, "allow")
    except Exception:  # noqa: BLE001
        pass
    state.hub.publish({"kind": "firewall", "firewall": state.firewall_snapshot()})
    return {"ok": removed is not None}


@router.post("/quarantine")
def set_quarantine(req: QuarantineReq):
    """R13 panic mode: the agent drops all new inbound connections kernel-side."""
    state.quarantine = req.on
    state.hub.publish({"kind": "firewall", "firewall": state.firewall_snapshot()})
    if req.on:
        state.add_alert("quarantine", "QUARANTINE ON — all new inbound connections are being dropped kernel-side", "critical")
    else:
        state.add_alert("quarantine", "quarantine lifted — normal traffic flow restored", "low")
    return {"ok": True, "quarantine": state.quarantine}
