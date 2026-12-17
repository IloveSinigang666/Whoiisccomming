"""WebSocket endpoint: streams flows, threats, stats, firewall updates."""
import asyncio

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from .state import state

router = APIRouter()


@router.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    # initial snapshot
    await ws.send_json({"kind": "flows", "flows": state.snapshot_flows()})
    await ws.send_json({"kind": "firewall", "firewall": state.firewall_snapshot()})

    async def reader():
        # client -> server messages (reserved for future: filters, acks)
        while True:
            await ws.receive_text()

    async def writer():
        async for msg in state.hub.subscribe():
            await ws.send_json(msg)

    tasks = [asyncio.create_task(reader()), asyncio.create_task(writer())]
    done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_EXCEPTION)
    for t in pending:
        t.cancel()
    try:
        await ws.close()
    except Exception:
        pass
