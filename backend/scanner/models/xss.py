import aiohttp
from typing import List, Dict, Any
from utils.urltools import set_query_param

DEFAULT_HEADERS = {
    "User-Agent": "SecureScanBot/1.0",
    "Accept": "text/html,*/*;q=0.8",
}


async def test_reflected_xss(session: aiohttp.ClientSession, url: str, payloads: List[str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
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
                    
                    if payload in text:
                        if _is_payload_in_source(payload, text):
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


def _is_payload_in_source(payload: str, html_source: str) -> bool:
   
    idx = html_source.find(payload)
    if idx == -1:
        return False
    
    # Check NOT in HTML comment
    comment_start = html_source.rfind("<!--", 0, idx)
    comment_end = html_source.find("-->", idx)
    if comment_start != -1 and (comment_end == -1 or comment_end > idx):
        return False  # Inside comment
    
    # Check NOT escaped/encoded as HTML entities
    # e.g., &lt;script&gt; instead of <script>
    context = html_source[max(0, idx-20):idx+len(payload)+20]
    if "&lt;" in context or "&gt;" in context or "&quot;" in context or "&#" in context:
        return False
    
    # Check NOT in disabled context (style/script[type=text/plain])
    script_start = html_source.rfind("<script", 0, idx)
    if script_start != -1:
        script_tag_end = html_source.find(">", script_start)
        script_tag = html_source[script_start:script_tag_end]
        if 'type=' in script_tag and 'text/plain' in script_tag:
            return False
    
    return True
