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

PATTERNS = [
    r"AKIA[0-9A-Z]{16}",  # AWS Access Key
    r"BEGIN\\s+RSA\\s+PRIVATE\\s+KEY",
    r"(?i)password\\s*=",
    r"(?i)api[_-]?key\\s*[:=]",
    r"(?i)secret\\s*[:=]"
]

async def run(session, url, payloads) -> List[Dict]:
    findings: List[Dict] = []
    pats = payloads.get("disclosure_patterns", PATTERNS)
    try:
        async with session.request("GET", url, allow_redirects=True) as r:
            text = await r.text(errors="ignore")
            for p in pats:
                m = re.search(p, text)
                if m:
                    findings.append({
                        "vuln_type": "info_disclosure",
                        "severity": "high",
                        "url": url,
                        "evidence": f"pattern: {p} -> {_shorten(m.group(0), 64)}"
                    })
    except Exception:
        pass
    return findings
