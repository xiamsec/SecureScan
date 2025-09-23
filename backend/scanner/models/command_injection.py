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

SAFE_MARKERS = [";echo-ci-probe-123;", "&&echo-ci-probe-123", "|echo-ci-probe-123|"]

async def run(session, url, payloads) -> List[Dict]:
    findings: List[Dict] = []
    params = _params_of(url)
    targets = payloads.get("cmdi", SAFE_MARKERS)
    for k in params:
        for pl in targets:
            test = _set_param(url, k, pl)
            try:
                async with session.request("GET", test, allow_redirects=True) as r:
                    text = await r.text(errors="ignore")
                    if "ci-probe-123" in text:
                        findings.append({
                            "vuln_type": "command_injection",
                            "severity": "high",
                            "url": test,
                            "param": k,
                            "payload": pl,
                            "evidence": "marker reflected in response"
                        })
                        break
            except Exception:
                continue
    return findings
