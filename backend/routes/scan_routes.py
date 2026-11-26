# backend/routes/scan_routes.py
import asyncio
import json
import logging
import os
from pathlib import Path
from typing import Optional, List
from urllib.parse import urlparse, urlunparse

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    WebSocket,
    WebSocketDisconnect,
    Body,
    Query,
    Response,
)
from pydantic import BaseModel
from sqlalchemy.orm import Session

# --- Project deps ---
from database.db import get_db
from database.models import Scan, User, Finding
from auth.auth import get_current_user
from database.db import SessionLocal
from config.settings import settings
from scanner.catalog import CATEGORY_IDS, LOAD_DEFAULTS, public_catalog
from scanner.load_engine import build_plan, clamp_options
from scanner.suite import run_test_suite
from scanner.web_vitals import find_chrome
from scanner.core import (
    PROGRESS,
    PROGRESS_META,
    EVENTS,
    TASKS,
    start_task,
    stop_task,
    get_progress,
    run_scan,
    compute_summary,
)

logger = logging.getLogger(__name__)

# --------------------------------------------------------------------
# Payloads loader & URL normalizer
# --------------------------------------------------------------------
PAYLOADS_PATH = Path(__file__).resolve().parents[1] / "scanner" / "payloads.json"

def _load_payloads() -> dict:
    try:
        data = json.loads(PAYLOADS_PATH.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("payloads.json must be a JSON object")
        return data
    except Exception as e:
        logger.error(f"Error loading payloads: {e}")
        # Safe defaults
        return {
            "xss": [],
            "sqli": [],
            "lfi": [],
            "open_redirect": [],
            "ssrf": [],
            "cmd_injection": [],
        }

def normalize_url(url: str) -> str:
    p = urlparse(url.strip())
    return urlunparse(p._replace(fragment=""))

# --------------------------------------------------------------------
# Request model & helpers
# --------------------------------------------------------------------
class StartScanBody(BaseModel):
    target_url: Optional[str] = None
    url: Optional[str] = None
    target: Optional[str] = None
    mode: Optional[str] = "normal"   # normal | deep | quick | advanced
    # Test Configuration (leave out = the classic Normal / Deep scan)
    categories: Optional[List[str]] = None   # security | performance | load | infra
    options: Optional[dict] = None           # {"load": {...}, "host_header": "..."}
    load_confirmed: bool = False              # second, explicit confirmation for load testing…
    confirm_host: Optional[str] = None        # …by typing the target host name

def normalize_mode(mode: Optional[str]) -> str:
    if not mode:
        return "normal"
    m = mode.lower().strip()
    if m in ("normal", "deep"):
        return m
    if m in ("quick", "fast", "basic"):
        return "normal"
    if m in ("advanced", "full", "intense"):
        return "deep"
    return "normal"

def pick_url(body: Optional[StartScanBody], q_target_url: Optional[str], q_url: Optional[str], q_target: Optional[str]) -> str:
    for v in [
        (body.target_url if body else None),
        (body.url if body else None),
        (body.target if body else None),
        q_target_url,
        q_url,
        q_target,
    ]:
        if v:
            return v
    return ""

# --------------------------------------------------------------------
# Routers (শুধু APIRouter; এখানে কখনো app.include_router করবেন না)
# --------------------------------------------------------------------
router = APIRouter(prefix="/api/scans", tags=["scans"])
router_alias = APIRouter(prefix="/api/scan", tags=["scans (alias)"])
router_legacy = APIRouter(tags=["legacy"])

# ------------------- Test Configuration catalog --------------------
@router.get("/catalog")
def catalog(current_user: User = Depends(get_current_user)):
    return {
        "categories": public_catalog(),
        "load_defaults": LOAD_DEFAULTS,
        "load_limits": {
            "max_users": settings.LOAD_MAX_USERS, "max_rps": settings.LOAD_MAX_RPS,
            "max_duration_seconds": settings.LOAD_MAX_DURATION_SECONDS, "max_requests": settings.LOAD_MAX_REQUESTS,
        },
        "machine": {"cpus": os.cpu_count() or 1, "chrome": bool(find_chrome(settings.CHROME_PATH))},
    }

# ------------------- WebSocket: live JSON events --------------------
@router.websocket("/ws/{scan_id}")
async def ws_events(websocket: WebSocket, scan_id: int):
    await websocket.accept()
    q = EVENTS[scan_id]
    try:
        while True:
            try:
                evt = await asyncio.wait_for(q.get(), timeout=1.0)
                await websocket.send_text(json.dumps(evt))
            except asyncio.TimeoutError:
                pct = int(get_progress(scan_id) or 0)
                meta = PROGRESS_META.get(scan_id, {})
                await websocket.send_text(json.dumps({
                    "type": "progress",
                    "scan_id": scan_id,
                    "progress": pct,
                    "tested": int(meta.get("tested") or 0),
                    "total": int(meta.get("total") or 0),
                    "eta_seconds": int(meta.get("eta_seconds") or 0),
                }))
                if pct >= 100:
                    break

            task = TASKS.get(scan_id)
            if task is None or task.done():
                if int(get_progress(scan_id) or 0) >= 100:
                    break
    except WebSocketDisconnect:
        logger.info(f"WS disconnected for scan {scan_id}")
    except Exception as e:
        logger.exception(f"WS error for scan {scan_id}: {e}")

# --------------------- Start scan (POST + GET) ----------------------
@router.post("/start")
async def start_scan(
    body: Optional[StartScanBody] = Body(default=None),
    target_url_q: Optional[str] = Query(default=None),
    url_q: Optional[str] = Query(default=None),
    target_q: Optional[str] = Query(default=None),
    mode_q: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    target_url = pick_url(body, target_url_q, url_q, target_q).strip()
    mode_in = (body.mode if (body and body.mode) else mode_q)
    mode = normalize_mode(mode_in)

    if not target_url:
        raise HTTPException(status_code=422, detail="target_url (or url/target) is required")
    if not (target_url.startswith("http://") or target_url.startswith("https://")):
        raise HTTPException(status_code=400, detail="target_url must include http:// or https://")

    canonical = normalize_url(target_url)
    categories = [c for c in CATEGORY_IDS if c in ((body.categories if body else None) or [])]
    options = dict((body.options if body else None) or {})

    if body and body.categories is not None and not categories:
        raise HTTPException(status_code=422, detail="Select at least one test category")
    if "load" in categories:
        host = (options.get("host_header") or (options.get("load") or {}).get("host_header") or urlparse(canonical).hostname or "").lower()
        typed = (body.confirm_host or "").strip().lower()
        if not body.load_confirmed or typed != host:
            raise HTTPException(status_code=400, detail=f"Load testing needs explicit confirmation: type the host name '{host}'")
        options["load"] = clamp_options({**LOAD_DEFAULTS, **(options.get("load") or {})})
        options["load"]["plan"] = build_plan(options["load"])

    scan = Scan(target_url=canonical, mode=mode, status="queued", owner_id=current_user.id,
                categories=",".join(categories) or None, options=json.dumps(options) if categories else None)
    db.add(scan)
    db.commit()
    db.refresh(scan)

    payloads = _load_payloads()
    loop = asyncio.get_running_loop()
    if categories:  # Test Configuration run — its own DB session, it outlives this request
        start_task(loop, run_test_suite(SessionLocal(), scan.id, mode, canonical, categories, payloads, options), scan.id)
    else:
        start_task(loop, run_scan(db, scan.id, mode, canonical, payloads), scan.id)

    return {"scan_id": scan.id, "status": "queued", "id": scan.id, "categories": categories,
            "load_plan": (options.get("load") or {}).get("plan")}

@router.get("/start", include_in_schema=False)
async def start_scan_get(
    target_url: Optional[str] = Query(default=None),
    url: Optional[str] = Query(default=None),
    target: Optional[str] = Query(default=None),
    mode: Optional[str] = Query(default="normal"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    body = StartScanBody(target_url=target_url, url=url, target=target, mode=mode)
    return await start_scan(body, None, None, None, None, db, current_user)

# ---------------- Stop/Cancel, Get, Progress, Findings, Summary -----
@router.post("/{scan_id}/stop")
def stop_scan(scan_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    s = db.query(Scan).filter(Scan.id == scan_id, Scan.owner_id == current_user.id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Scan not found")
    stop_task(scan_id)
    return {"message": "stop signaled"}

@router.post("/{scan_id}/cancel", include_in_schema=False)
def cancel_scan_alias(scan_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    return stop_scan(scan_id, db, current_user)

@router.get("/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    s = db.query(Scan).filter(Scan.id == scan_id, Scan.owner_id == current_user.id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {
        "id": s.id,
        "target_url": s.target_url,
        "status": s.status,
        "progress": int(PROGRESS.get(scan_id, getattr(s, "progress", 0) or 0)),
        "mode": s.mode,
        "created_at": getattr(s, "created_at", None),
        "categories": [c for c in (s.categories or "").split(",") if c],
        "options": json.loads(s.options) if s.options else None,
        "category_status": PROGRESS_META.get(scan_id, {}).get("categories", {}),
    }

@router.get("/{scan_id}/progress")
def progress(scan_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    s = db.query(Scan).filter(Scan.id == scan_id, Scan.owner_id == current_user.id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Scan not found")
    meta = PROGRESS_META.get(scan_id, {})
    return {
        "progress": int(PROGRESS.get(scan_id, 0)),
        "status": s.status,
        "tested": int(meta.get("tested") or 0),
        "total": int(meta.get("total") or 0),
        "eta_seconds": int(meta.get("eta_seconds") or 0),
        "category_status": meta.get("categories", {}),
    }

@router.get("/{scan_id}/findings")
@router.get("/findings/{scan_id}", include_in_schema=False)
def get_findings(scan_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    s = db.query(Scan).filter(Scan.id == scan_id, Scan.owner_id == current_user.id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Scan not found")
    rows: List[Finding] = db.query(Finding).filter(Finding.scan_id == scan_id).order_by(Finding.id.desc()).all()
    def ts(row): return getattr(row, "found_at", getattr(row, "created_at", None))
    return {"findings": [
        {
            "id": r.id,
            "vuln_type": r.vuln_type,
            "severity": r.severity,
            "proof_url": r.proof_url,
            "payload": r.payload,
            "evidence": r.evidence,
            "category": r.category or "security",
            "confidence": r.confidence or "potential",
            "found_at": ts(r),
        } for r in rows
    ]}

@router.get("/{scan_id}/summary")
def get_summary(scan_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    s = db.query(Scan).filter(Scan.id == scan_id, Scan.owner_id == current_user.id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Scan not found")
    return compute_summary(db, scan_id)

@router.get("")
def list_scans(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    q = (
        db.query(Scan)
        .filter(Scan.owner_id == current_user.id)
        .order_by(Scan.id.desc())
        .limit(50)
        .all()
    )
    return [{
        "id": s.id,
        "target_url": s.target_url,
        "mode": s.mode,
        "status": s.status,
        "progress": int(PROGRESS.get(s.id, getattr(s, "progress", 0) or 0)),
        "created_at": getattr(s, "created_at", None),
        "categories": [c for c in (s.categories or "").split(",") if c],
    } for s in q]

# explicit exports
__all__ = ["router", "router_alias", "router_legacy"]
