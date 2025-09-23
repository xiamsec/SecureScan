# backend/routes/ws_manager.py
from fastapi import WebSocket
from typing import Dict, Set, Any
import asyncio
import json

_connections: Dict[int, Set[WebSocket]] = {}
_lock = asyncio.Lock()

async def connect(scan_id: int, websocket: WebSocket):
    await websocket.accept()
    if scan_id not in _connections:
        _connections[scan_id] = set()
    _connections[scan_id].add(websocket)

async def disconnect(scan_id: int, ws: WebSocket):
    async with _lock:
        conns = _connections.get(scan_id)
        if conns and ws in conns:
            conns.remove(ws)
            if not conns:
                _connections.pop(scan_id, None)

async def notify_progress(scan_id: int, progress: int, status: str):
    if scan_id not in _connections:
        return
    message = {"type": "progress", "scan_id": scan_id, "progress": progress, "status": status}
    for ws in _connections[scan_id]:
        try:
            await ws.send_json(message)
        except Exception:
            await disconnect(scan_id, ws)

async def notify_finding(scan_id: int, finding: dict):
    if scan_id not in _connections:
        return
    message = {"type": "finding", "scan_id": scan_id, "finding": finding}
    for ws in _connections[scan_id]:
        try:
            await ws.send_json(message)
        except Exception:
            await disconnect(scan_id, ws)

async def _broadcast(scan_id: int, payload: Dict[str, Any]):
    async with _lock:
        conns = list(_connections.get(scan_id, []))
    if not conns:
        return
    data = json.dumps(payload, default=str)
    to_remove = []
    for ws in conns:
        try:
            await ws.send_text(data)
        except Exception:
            to_remove.append(ws)
    if to_remove:
        async with _lock:
            for ws in to_remove:
                if ws in _connections.get(scan_id, set()):
                    _connections[scan_id].remove(ws)
