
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

CANDIDATES = ["{{7*7}}", "${{7*7}}", "#{7*7}"]

async def run(session, url, payloads) -> List[Dict]:
    findings: List[Dict] = []
    params = _params_of(url)
    probes = payloads.get("ssti", CANDIDATES)
    for k in params:
        for pl in probes:
            test = _set_param(url, k, pl)
            try:
                async with session.request("GET", test, allow_redirects=True) as r:
                    text = await r.text(errors="ignore")
                    if "49" in text and pl not in text:  # evaluated result appears without literal payload
                        findings.append({
                            "vuln_type": "ssti",
                            "severity": "high",
                            "url": test,
                            "param": k,
                            "payload": pl,
                            "evidence": "expression evaluated (49)"
                        })
                        break
                    # template error heuristics
                    if re.search(r"(TemplateSyntaxError|must be str|UndefinedError|Thymeleaf|Handlebars)", text, re.I):
                        findings.append({
                            "vuln_type": "ssti",
                            "severity": "medium",
                            "url": test,
                            "param": k,
                            "payload": pl,
                            "evidence": "template engine error signature"
                        })
                        break
            except Exception:
                continue
    return findings
