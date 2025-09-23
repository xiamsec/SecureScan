# -*- coding: utf-8 -*-
# New vulnerability module for SecureScan
# Design: non-destructive, safe probes only. Cooperates with central cancel/throttle in core via short timeouts.
# Contract:
#   async def run(session, url, payloads) -> list[dict]
# Returns list of finding dicts with keys:
#   vuln_type, severity, url, param (optional), payload (optional), evidence (short string)
# Note: Core should handle dedup/simhash/cancel/progress and persistence.
import asyncio
import re
import time
from typing import List, Dict, Optional
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

# Local tiny helpers (avoid circular imports); core may still wrap/guard results.
def _params_of(url: str):
    return dict(parse_qsl(urlparse(url).query, keep_blank_values=True))

def _set_param(u: str, k: str, v: str) -> str:
    p = urlparse(u)
    qs = dict(parse_qsl(p.query, keep_blank_values=True))
    qs[k] = v
    return urlunparse((p.scheme, p.netloc, p.path, p.params, urlencode(qs, doseq=True), p.fragment))

def _same_origin(a: str, b: str) -> bool:
    A, B = urlparse(a), urlparse(b)
    return (A.scheme, A.netloc) == (B.scheme, B.netloc)

def _shorten(s: str, n: int = 160) -> str:
    s = s or ""
    return s[:n] + ("..." if len(s) > n else "")

DEFAULT_PATHS = ["/", "/assets/", "/backup/", "/backups/", "/old/", "/logs/", "/.git/", "/.svn/"]

async def run(session, url, payloads) -> List[Dict]:
    findings: List[Dict] = []
    base = urlparse(url)
    paths = payloads.get("dir_index_paths", DEFAULT_PATHS)
    for p in paths:
        target = urlunparse((base.scheme, base.netloc, p, "", "", ""))
        try:
            async with session.request("GET", target, allow_redirects=True) as r:
                text = await r.text(errors="ignore")
                if r.status == 200 and re.search(r"Index of /|Directory listing for|<title>Index of", text, re.I):
                    findings.append({
                        "vuln_type": "dir_indexing",
                        "severity": "medium",
                        "url": target,
                        "evidence": "directory listing signature"
                    })
        except Exception:
            continue
    return findings
