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
    origin = "https://evil.example"
    try:
        async with session.request("GET", url, headers={"Origin": origin}, allow_redirects=False) as r:
            aco = r.headers.get("Access-Control-Allow-Origin", "")
            acc = r.headers.get("Access-Control-Allow-Credentials", "")
            if aco == "*" and acc.lower() == "true":
                findings.append({
                    "vuln_type": "cors",
                    "severity": "high",
                    "url": url,
                    "evidence": "ACA-Origin:* with Credentials:true"
                })
            elif aco == origin:
                findings.append({
                    "vuln_type": "cors",
                    "severity": "medium",
                    "url": url,
                    "evidence": "Reflected Origin permitted"
                })
    except Exception:
        pass
    return findings
