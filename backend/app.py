# backend/app.py
import os
import json
import logging
import logging.config
from pathlib import Path

import uvicorn
import yaml
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from slowapi.middleware import SlowAPIMiddleware
from config.settings import settings
from database.db import Base, engine, ensure_columns
from routes.auth_routes import auth_router
from routes.scan_routes import (
    router as scan_router,
    router_alias as scan_router_alias,
    router_legacy as scan_router_legacy,
)
from routes.payload_routes import router as payload_router
from routes.report_routes import router as report_router

# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #
BASE_DIR = Path(__file__).resolve().parent
FRONTEND_DIST = BASE_DIR.parent / "frontend" / "dist"



# --------------------------------------------------------------------------- #
# FastAPI App
# --------------------------------------------------------------------------- #

app = FastAPI(
    title="SecureScan API",
    version="0.2.0",
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
    redoc_url="/api/redoc",
)

# --------------------------------------------------------------------------- #
# Logging
# --------------------------------------------------------------------------- #
logging_config = BASE_DIR / "logging.yaml"
if logging_config.exists():
    with open(logging_config, "r") as f:
        cfg = yaml.safe_load(f)
        logging.config.dictConfig(cfg)

logger = logging.getLogger("backend")
logger.info("🚀 SecureScan starting up...")

# --------------------------------------------------------------------------- #
# Database
# --------------------------------------------------------------------------- #
Base.metadata.create_all(bind=engine)
ensure_columns()

# --------------------------------------------------------------------------- #
# CORS (⚠️ Routers-এর আগে)
# --------------------------------------------------------------------------- #
DEFAULT_CORS = ["http://localhost:5173", "http://127.0.0.1:5173"]

def _normalize_origins(val):
    if not val:
        return DEFAULT_CORS
    if isinstance(val, list):
        return val or DEFAULT_CORS
    if isinstance(val, str):
        s = val.strip()
        if s.startswith("["):
            try:
                parsed = json.loads(s)
                return parsed if isinstance(parsed, list) else [s]
            except Exception:
                pass
        if "," in s:
            return [x.strip() for x in s.split(",") if x.strip()]
        return [s]
    return DEFAULT_CORS

ALLOWED_ORIGINS = _normalize_origins(getattr(settings, "CORS_ORIGINS", None))

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],  # OPTIONS সহ সব method
    allow_headers=["*"],
    expose_headers=["*"],
)

# --------------------------------------------------------------------------- #
# Rate Limiting
# --------------------------------------------------------------------------- #
limiter = Limiter(key_func=get_remote_address, default_limits=["100/minute"])
app.state.limiter = limiter
app.add_middleware(SlowAPIMiddleware)

@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    try:
        return await call_next(request)
    except RateLimitExceeded:
        return Response(
            content='{"detail":"Too Many Requests"}',
            status_code=429,
            media_type="application/json",
        )

# --------------------------------------------------------------------------- #
# Routers (সবকিছু /api এর নিচে)
# --------------------------------------------------------------------------- #
app.include_router(auth_router, prefix="/api", tags=["auth"])
app.include_router(scan_router)           # /api/scans/...
app.include_router(scan_router_alias)     # /api/scan/...
app.include_router(scan_router_legacy)    # /scan/quick (legacy support)
app.include_router(payload_router, prefix="/api")
app.include_router(report_router)

# --------------------------------------------------------------------------- #
# Frontend Serve (SPA build হলে)
# --------------------------------------------------------------------------- #
if FRONTEND_DIST.exists():
    app.mount("/", StaticFiles(directory=FRONTEND_DIST, html=True), name="frontend")

    @app.get("/{full_path:path}")
    async def serve_frontend(full_path: str):
        index_file = FRONTEND_DIST / "index.html"
        if index_file.exists():
            return FileResponse(index_file)
        return Response(
            content='{"detail":"Frontend not built yet. Run `npm run build`."}',
            status_code=503,
            media_type="application/json",
        )

# --------------------------------------------------------------------------- #
# Health & Favicon
# --------------------------------------------------------------------------- #
@app.get("/api/health")
def health():
    return {"status": "ok", "version": "0.2.0"}

@app.get("/favicon.ico")
async def favicon():
    path = FRONTEND_DIST / "favicon.ico"
    return FileResponse(path) if path.exists() else Response(status_code=404)

# --------------------------------------------------------------------------- #
# Dev Entrypoint
# --------------------------------------------------------------------------- #
if __name__ == "__main__":
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)
