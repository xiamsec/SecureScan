# backend/scanner/models/ssrf.py
import asyncio
from typing import List, Dict
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import aiohttp

# Parameters that commonly trigger server-side fetches
SSRF_PARAM_HINTS = ("url", "link", "next", "target", "dest", "redirect", "image", "avatar", "feed", "file", "callback")

# Response/body hints that suggest blocked/attempted internal access
BLOCK_HINTS = (
    "metadata", "169.254.169.254", "localhost", "refused to connect", "connection refused",
    "ECONNREFUSED", "Timeout", "blocked", "denied", "forbidden", "bad gateway", "gateway timeout"
)

def _inject_query(url: str, key: str, value: str) -> str:
    p = urlparse(url)
    q = parse_qs(p.query)
    q[key] = [value]
    new_query = urlencode({k: v[0] if isinstance(v, list) else v for k, v in q.items()}, doseq=False)
    return urlunparse((p.scheme, p.netloc, p.path, p.params, new_query, p.fragment))

async def _try_get(session: aiohttp.ClientSession, url: str) -> tuple[int, str]:
    try:
        resp = await session.get(url, timeout=10, allow_redirects=True)
        status = resp.status
        try:
            body = await resp.text(errors="ignore")
        except Exception:
            body = ""
        return status, body
    except asyncio.TimeoutError:
        return 599, "Timeout"
    except Exception as e:
        return 0, str(e)

async def test_ssrf(session: aiohttp.ClientSession, url: str, ssrf_payloads: List[str]) -> List[Dict]:
    """
    Tries to detect SSRF by injecting payloads into suspicious query params.
    Uses payloads supplied from payloads.json under key "ssrf".
    """
    findings: List[Dict] = []

    p = urlparse(url)
    qs = parse_qs(p.query)

    # If URL has no query, we try with common param keys appended
    candidate_params = list(qs.keys()) or list(SSRF_PARAM_HINTS)

    # Try a small set first to avoid being too noisy
    limited_payloads = ssrf_payloads[:10] if len(ssrf_payloads) > 10 else ssrf_payloads

    for k in candidate_params:
        # Only attack keys that look SSRF’y or already present
        if k not in qs and k not in SSRF_PARAM_HINTS:
            continue

        for payload in limited_payloads:
            tampered = _inject_query(url, k, payload)
            status, body = await _try_get(session, tampered)

            evidence = []
            # status anomalies
            if status in (500, 502, 504, 599):
                evidence.append(f"HTTP {status}")
            # body hints
            bl = body.lower()
            if any(h in bl for h in BLOCK_HINTS):
                evidence.append("response contained SSRF block/timeout hints")
            # reflection of sensitive hosts/ips
            if "169.254.169.254" in bl or "localhost" in bl or "127.0.0.1" in bl:
                evidence.append("response reflected internal host strings")

            if evidence:
                findings.append({
                    "vuln_type": "SSRF (possible)",
                    "severity": "high" if "169.254.169.254" in bl else "medium",
                    "proof_url": tampered,
                    "payload": payload,
                    "evidence": "; ".join(evidence)
                })

    return findings
