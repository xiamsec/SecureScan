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

NOSQLI = ["admin' || '1'=='1", "%7B%22%24ne%22%3Anull%7D"]  # {"$ne":null}

async def _sig(session, u: str):
    try:
        async with session.request("GET", u, allow_redirects=True) as r:
            text = await r.text(errors="ignore")
            return r.status, len(text), text[:20000]
    except Exception:
        return 0, 0, ""

async def run(session, url, payloads) -> List[Dict]:
    findings: List[Dict] = []
    params = _params_of(url)
    base_s, base_len, base_text = await _sig(session, url)
    probes = payloads.get("nosqli", NOSQLI)
    for k in params:
        for pl in probes:
            test = _set_param(url, k, pl)
            s, ln, tx = await _sig(session, test)
            if s == base_s and abs(ln - base_len) > int(0.15 * (base_len + 1)):
                findings.append({
                    "vuln_type": "nosqli",
                    "severity": "high",
                    "url": test,
                    "param": k,
                    "payload": pl,
                    "evidence": f"length divergence {base_len}->{ln}"
                })
                break
            if re.search(r"(MongoError|E11000|BSON|Cast to ObjectId failed)", tx, re.I):
                findings.append({
                    "vuln_type": "nosqli",
                    "severity": "medium",
                    "url": test,
                    "param": k,
                    "payload": pl,
                    "evidence": "NoSQL error signature"
                })
                break
    return findings
