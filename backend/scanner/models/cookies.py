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
    try:
        async with session.request("GET", url, allow_redirects=True) as r:
            sc = r.headers.getall("Set-Cookie", [])
            for raw in sc:
                name = raw.split("=",1)[0]
                flags = raw.lower()
                issues = []
                if "httponly" not in flags: issues.append("HttpOnly")
                if "secure" not in flags and url.lower().startswith("https"): issues.append("Secure")
                if "samesite" not in flags: issues.append("SameSite")
                if issues:
                    findings.append({
                        "vuln_type": "insecure_cookie",
                        "severity": "low",
                        "url": url,
                        "evidence": f"{name}: missing " + ", ".join(issues)
                    })
    except Exception:
        pass
    return findings
