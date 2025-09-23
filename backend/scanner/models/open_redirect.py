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

async def run(session, url, payloads) -> List[Dict]:
    findings: List[Dict] = []
    params = _params_of(url)
    keys = [k.lower() for k in payloads.get("open_redirect", {}).get("params", ["next","url","redirect","return","dest","to"])]
    externs = payloads.get("open_redirect", {}).get("externals", ["https://example.org","//example.org"])
    for k in params:
        if k.lower() not in keys:
            continue
        for ext in externs:
            test = _set_param(url, k, ext)
            try:
                async with session.request("GET", test, allow_redirects=False) as r:
                    loc = r.headers.get("Location", "")
                    if loc.startswith("http://") or loc.startswith("https://") or loc.startswith("//"):
                        if not _same_origin(url, loc):
                            findings.append({
                                "vuln_type": "open_redirect",
                                "severity": "medium",
                                "url": test,
                                "param": k,
                                "payload": ext,
                                "evidence": f"Location => {_shorten(loc)}"
                            })
                            break
            except Exception:
                continue
    return findings
