import aiohttp
import re
import time
from typing import List, Dict, Any
from utils.urltools import set_query_param
from difflib import SequenceMatcher

DEFAULT_HEADERS = {"User-Agent": "SecureScanBot/1.0", "Accept": "text/html,*/*;q=0.8"}
SQL_ERRORS = re.compile(r"(SQL syntax|mysql_fetch|ORA-\d+|PostgreSQL|SQLite error|syntax error|Warning:.*mysql|Unclosed quotation mark|SQLSTATE\[|PDOException)", re.I)

async def _get(session: aiohttp.ClientSession, url: str) -> tuple[int, str, dict]:
    async with session.get(url, headers=DEFAULT_HEADERS, timeout=aiohttp.ClientTimeout(total=12)) as r:
        body = await r.text(errors="ignore")
        return r.status, body, dict(r.headers)

async def test_sqli(session: aiohttp.ClientSession, url: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    param = "id"

    # 1) Error-based
    err_payloads = ["'", '"', "')", '" )']
    for p in err_payloads:
        u = set_query_param(url, param, p)
        try:
            status, body, _ = await _get(session, u)
            if status < 500 and not body:
                continue
            if SQL_ERRORS.search(body or ""):
                findings.append({
                    "vuln_type": "SQLi",
                    "severity": "critical",
                    "proof_url": u,
                    "payload": p,
                    "evidence": "Matched DB error signature"
                })
                return findings
        except Exception:
            pass

    # 2) Boolean-based comparison
    true_u = set_query_param(url, param, "1' AND '1'='1")
    false_u = set_query_param(url, param, "1' AND '1'='2")
    try:
        _, body_t, _ = await _get(session, true_u)
        _, body_f, _ = await _get(session, false_u)
        ratio = SequenceMatcher(None, body_t, body_f).ratio()
        # If pages differ a lot (e.g., auth/logic branch), suspect injection
        if ratio < 0.7:
            findings.append({
                "vuln_type": "SQLi",
                "severity": "high",
                "proof_url": true_u,
                "payload": "AND boolean test",
                "evidence": f"Response similarity {ratio:.2f} between true/false"
            })
            return findings
    except Exception:
        pass

    # 3) Time-based (safe: short delay)
    start = time.perf_counter()
    time_u = set_query_param(url, param, "1' AND SLEEP(2)-- ")
    try:
        await _get(session, time_u)
        dt = time.perf_counter() - start
        if dt > 1.8:  # observed delay
            findings.append({
                "vuln_type": "SQLi",
                "severity": "high",
                "proof_url": time_u,
                "payload": "Time-based SLEEP(2)",
                "evidence": f"Response delayed {dt:.2f}s"
            })
            return findings
    except Exception:
        pass

    return findings