import aiohttp
from typing import List, Dict, Any
from utils.urltools import set_query_param

DEFAULT_HEADERS = {
    "User-Agent": "SecureScanBot/1.0",
    "Accept": "text/html,*/*;q=0.8",
}

# We only accept as XSS if payload appears unencoded in HTML response body (reflection proof)

async def test_reflected_xss(session: aiohttp.ClientSession, url: str, payloads: List[str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    # choose a parameter name that commonly reflects
    candidates = ["q", "s", "search", "x", "name"]
    for p in candidates:
        for payload in payloads:
            test_url = set_query_param(url, p, payload)
            try:
                async with session.get(test_url, headers=DEFAULT_HEADERS, timeout=aiohttp.ClientTimeout(total=12)) as r:
                    if r.status >= 400:
                        continue
                    ct = r.headers.get("Content-Type", "")
                    if "html" not in ct:
                        continue
                    text = await r.text(errors="ignore")
                    # Strict reflection: payload must appear verbatim (not URL-encoded) in body
                    if payload in text:
                        # minimal evidence snippet
                        idx = text.find(payload)
                        snippet = text[max(0, idx-40): idx+len(payload)+40]
                        findings.append({
                            "vuln_type": "XSS",
                            "severity": "high",
                            "proof_url": test_url,
                            "payload": payload,
                            "evidence": snippet
                        })
                        return findings  # one solid hit is enough per URL
            except Exception:
                continue
    return findings