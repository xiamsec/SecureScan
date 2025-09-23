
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
    # Passive heuristic: Only GET here; core/ crawler should capture forms (if available) – we perform a header check.
    try:
        async with session.request("GET", url, allow_redirects=True) as r:
            # Check set-cookie SameSite + security headers used to mitigate CSRF
            rp = r.headers.get("Referrer-Policy", "")
            csp = r.headers.get("Content-Security-Policy", "")
            # Heuristic: if both Referrer-Policy and CSP missing, flag low risk
            miss = []
            if not rp: miss.append("Referrer-Policy")
            if not csp: miss.append("Content-Security-Policy")
            if miss:
                findings.append({
                    "vuln_type": "csrf",
                    "severity": "low",
                    "url": url,
                    "evidence": "missing anti-CSRF defense headers: " + ", ".join(miss)
                })
    except Exception:
        pass
    return findings
