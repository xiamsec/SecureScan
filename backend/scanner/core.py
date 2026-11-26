from __future__ import annotations

import asyncio
import logging
import html
import time
import re
from asyncio import Queue
from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, List, Set, Tuple
from urllib.parse import urljoin, urlparse, urlunparse, parse_qsl, urlencode

import aiohttp
from bs4 import BeautifulSoup  
from sqlalchemy.orm import Session

from database.models import Scan, Finding
from scanner import fingerprint, cve_checker
# ---------------------------------------------------------------------------
# In-memory task state (imported by routes)
# ---------------------------------------------------------------------------
TASKS: Dict[int, asyncio.Task] = {}
PROGRESS: Dict[int, int] = defaultdict(int)
STOP_FLAGS: Dict[int, bool] = defaultdict(bool)

# per-scan async lock so concurrent DB writes (from many coroutines) are serialized
DB_LOCKS: Dict[int, asyncio.Lock] = defaultdict(asyncio.Lock)

# live events queue per scan_id; frontend WS এগুলো পড়ে
EVENTS: Dict[int, Queue] = defaultdict(Queue)

# meta for ETA calculation
PROGRESS_META: Dict[int, dict] = defaultdict(dict)

# ---------------------------------------------------------------------------
# HTTP / parsing utils
# ---------------------------------------------------------------------------
UA = "SecureScan/0.3 (+https://example.local)"
REQ_TIMEOUT = aiohttp.ClientTimeout(total=15)

DB_ERRORS = (
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "pg_query():",
    "psql: error",
    "ORA-00933",
    "SQLite3::query()",
    "SQL syntax",
)

PATH_PARAMS_HINT = ("file", "path", "page", "template", "include", "doc", "view")


def _canon(url: str) -> str:
    p = urlparse(url)
    return urlunparse(p._replace(fragment=""))


def _same_origin(a: str, b: str) -> bool:
    pa, pb = urlparse(a), urlparse(b)
    return (pa.scheme, pa.netloc) == (pb.scheme, pb.netloc)


def _set_param(url: str, key: str, val: str) -> str:
    p = urlparse(url)
    q = dict(parse_qsl(p.query, keep_blank_values=True))
    q[key] = val
    return urlunparse(p._replace(query=urlencode(q, doseq=True)))


async def _fetch_text(session: aiohttp.ClientSession, url: str) -> Tuple[int, str, str]:
    """GET URL and return (status, text, final_url). Robust to decode errors."""
    try:
        async with session.get(url, allow_redirects=True) as resp:
            text = await resp.text(errors="ignore")
            final = str(resp.url)
            return resp.status, text, final
    except Exception as e:
        logging.debug(f"GET fail {url}: {e}")
        return 0, "", url


async def _head_ok(session: aiohttp.ClientSession, url: str) -> Tuple[int, str]:
    try:
        async with session.get(url, allow_redirects=False) as resp:
            return resp.status, resp.headers.get("Location", "")
    except Exception:
        return 0, ""


# ---------------------------------------------------------------------------
# Crawler (same-origin, bounded, cancel-aware)
# ---------------------------------------------------------------------------
async def _crawl(base_url: str, mode: str, session: aiohttp.ClientSession, scan_id: int) -> List[str]:
    """Return a list of same-origin URLs to test."""
    max_depth = 1 if mode == "normal" else 3
    max_pages = 40 if mode == "normal" else 150

    origin = _canon(base_url)
    seen: Set[str] = {origin}
    q: asyncio.Queue[Tuple[str, int]] = asyncio.Queue()
    await q.put((origin, 0))

    urls: List[str] = []

    while not q.empty() and len(urls) < max_pages:
        if STOP_FLAGS.get(scan_id):
            break
        url, d = await q.get()
        urls.append(url)

        if d >= max_depth:
            continue

        status, text, final = await _fetch_text(session, url)
        if status == 0:
            continue

        try:
            soup = BeautifulSoup(text, "html.parser")
            for a in soup.find_all("a", href=True):
                nxt = urljoin(final, a["href"])
                nxt = _canon(nxt)
                if nxt.startswith(("mailto:", "javascript:")):
                    continue
                if not _same_origin(origin, nxt):
                    continue
                if nxt not in seen:
                    seen.add(nxt)
                    await q.put((nxt, d + 1))
        except Exception as e:
            logging.debug(f"parse fail {url}: {e}")

    return urls


# ---------------------------------------------------------------------------
# Vulnerability checks
# ---------------------------------------------------------------------------
@dataclass
class FindingObj:
    vuln_type: str
    severity: str
    proof_url: str
    payload: str
    evidence: str
    category: str = ""     # security | performance | load | infra (empty = security)
    confidence: str = ""   # confirmed | potential | info (empty = DEFAULT_CONFIDENCE)


# How sure each heuristic is when it fires: "confirmed" = observed directly,
# "potential" = an indicator to verify by hand (e.g. a reflected marker is not proof of execution).
DEFAULT_CONFIDENCE = {
    "SQL Injection (errors/reflection)": "potential",
    "Local File Inclusion": "confirmed",
    "Open Redirect": "confirmed",
    "Command Injection": "potential",
    "SSTI": "potential",
    "NoSQL Injection": "potential",
    "CORS Misconfig": "confirmed",
    "Sensitive Info Disclosure": "potential",
    "Security Headers": "confirmed",
    "Insecure Cookie": "confirmed",
    "Directory Indexing": "confirmed",
}


# REPLACE the existing check_xss with this
async def check_xss(session, url, payloads: List[str]) -> List[FindingObj]:
    out: List[FindingObj] = []
    # if no payloads provided, use a safe small default set
    plds = payloads or ['<script>alert(1)</script>', '"><img src=x onerror=alert(1)>']

    # collect params; if none, we'll probe with default keys
    params = dict(parse_qsl(urlparse(url).query, keep_blank_values=True))
    keys = list(params.keys()) if params else ["q", "search", "id", "s"]

    for k in keys:
        for payload in plds:
            test_url = _set_param(url, k, payload)
            status, text, final = await _fetch_text(session, test_url)
            if status == 0:
                continue
            txt = text or ""
            # robust matching
            found = (
                payload in txt
                or html.escape(payload) in txt
                or payload.lower() in txt.lower()
                or html.unescape(txt).find(payload) != -1
            )
            if found:
                raw = payload in txt  # unencoded = the browser would run it
                out.append(
                    FindingObj(
                        vuln_type="Reflected XSS",
                        severity="high" if raw else "medium",
                        proof_url=final,
                        payload=payload,
                        evidence="payload reflected unencoded in the response" if raw
                        else "payload reflected in an altered / encoded form — verify manually",
                        confidence="confirmed" if raw else "potential",
                    )
                )
                # for this param, one payload is enough
                break
        # small pause to be polite (optional)
    return out


# REPLACE the existing check_sqli with this
async def check_sqli(session, url, payloads: List[str]) -> List[FindingObj]:
    out: List[FindingObj] = []
    # use given payloads or small default set
    inj = payloads or ["' OR '1'='1", "'; DROP TABLE users; --", "\" OR \"1\"=\"1\""]
    params = dict(parse_qsl(urlparse(url).query, keep_blank_values=True))
    keys = list(params.keys()) if params else ["id", "user", "q"]

    for k in keys:
        for payload in inj:
            test_url = _set_param(url, k, payload)
            status, text, final = await _fetch_text(session, test_url)
            if status == 0:
                continue
            txt = (text or "").lower()
            if any(err.lower() in txt for err in DB_ERRORS) or payload.lower() in txt:
                out.append(
                    FindingObj(
                        vuln_type="SQL Injection (errors/reflection)",
                        severity="critical",
                        proof_url=final,
                        payload=payload,
                        evidence="database error or payload reflected",
                    )
                )
                break
        # stop trying other payloads for this key if found
        if out:
            break
    return out



# REPLACE existing check_lfi with this
async def check_lfi(session, url, payloads: List[str]) -> List[FindingObj]:
    out: List[FindingObj] = []
    q = dict(parse_qsl(urlparse(url).query, keep_blank_values=True))
    # if no params, we'll probe with likely parameter names
    if not q:
        probe_keys = ["file", "path", "page", "include", "doc", "view"]
    else:
        probe_keys = [k for k in q.keys() if any(h in k.lower() for h in PATH_PARAMS_HINT)]
        if not probe_keys:
            probe_keys = list(q.keys())

    tests = payloads or ["../../../../../../etc/passwd", "..\\..\\..\\..\\..\\Windows\\win.ini"]
    lin_marker = "root:x:"

    for k in probe_keys:
        for pl in tests:
            test_url = _set_param(url, k, pl)
            status, text, final = await _fetch_text(session, test_url)
            if status == 0:
                continue
            txt = text or ""
            if lin_marker in txt or "win.ini" in txt.lower():
                out.append(
                    FindingObj(
                        vuln_type="Local File Inclusion",
                        severity="high",
                        proof_url=final,
                        payload=pl,
                        evidence="system file contents detected",
                    )
                )
                break
        if out:
            break
    return out



async def check_open_redirect(session, url) -> List[FindingObj]:
    out: List[FindingObj] = []
    params = dict(parse_qsl(urlparse(url).query, keep_blank_values=True))
    for key in ("next", "url", "redirect", "dest", "target"):
        if key in params:
            evil = "https://example.com/evil"
            test_url = _set_param(url, key, evil)
            code, loc = await _head_ok(session, test_url)
            if code in (301, 302, 303, 307, 308) and loc.startswith(evil):
                out.append(
                    FindingObj(
                        vuln_type="Open Redirect",
                        severity="medium",
                        proof_url=test_url,
                        payload=evil,
                        evidence=f"redirects ({code}) to attacker-controlled URL",
                    )
                )
            break
    return out


# ---------------------------------------------------------------------------
# DB helpers (async, lock-guarded)
# ---------------------------------------------------------------------------
# REPLACE existing _save_finding with this
async def _save_finding(db: Session, scan_id: int, f: FindingObj):
    """
    Run DB save in threadpool to avoid blocking the event loop.
    Deduplicate logic preserved.
    """
    loop = asyncio.get_running_loop()

    def _sync_save(db_local, scan_id_local, f_local):
        try:
            # dedupe on (scan_id, vuln_type, proof_url, payload)
            exists = (
                db_local.query(Finding)
                .filter(
                    Finding.scan_id == scan_id_local,
                    Finding.vuln_type == f_local.vuln_type,
                    Finding.proof_url == f_local.proof_url,
                    Finding.payload == f_local.payload,
                )
                .first()
            )
            if not exists:
                row = Finding(
                    scan_id=scan_id_local,
                    vuln_type=f_local.vuln_type,
                    severity=f_local.severity,
                    proof_url=f_local.proof_url,
                    payload=f_local.payload,
                    evidence=f_local.evidence,
                    category=f_local.category or "security",
                    confidence=f_local.confidence or DEFAULT_CONFIDENCE.get(f_local.vuln_type, "potential"),
                )
                db_local.add(row)
                db_local.commit()
            return True
        except Exception:
            try:
                db_local.rollback()
            except Exception:
                pass
            return False

    # Acquire same lock (to avoid concurrent DB access)
    lock = DB_LOCKS[scan_id]
    async with lock:
        ok = await loop.run_in_executor(None, _sync_save, db, scan_id, f)

    # push live event (non-blocking)
    try:
        await EVENTS[scan_id].put(
            {
                "type": "finding",
                "scan_id": scan_id,
                "vuln_type": f.vuln_type,
                "severity": f.severity,
                "proof_url": f.proof_url,
                "payload": f.payload,
                "evidence": f.evidence,
                "category": f.category or "security",
                "confidence": f.confidence or DEFAULT_CONFIDENCE.get(f.vuln_type, "potential"),
                "ts": time.time(),
            }
        )
    except Exception:
        logging.debug("failed to push finding event")





# REPLACE _update_progress
async def _update_progress(db: Session, scan_id: int, pct: int):
    pct = max(0, min(100, int(pct)))
    PROGRESS[scan_id] = pct
    lock = DB_LOCKS[scan_id]

    def _sync_update(db_local, scan_id_local, pct_local):
        try:
            s = db_local.query(Scan).get(scan_id_local)
            if s:
                s.progress = pct_local
                db_local.commit()
        except Exception:
            try:
                db_local.rollback()
            except Exception:
                pass

    async with lock:
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, _sync_update, db, scan_id, pct)


# REPLACE _set_status
async def _set_status(db: Session, scan_id: int, status: str, pct: int | None = None):
    lock = DB_LOCKS[scan_id]

    def _sync_set(db_local, scan_id_local, status_local, pct_local):
        try:
            s = db_local.query(Scan).get(scan_id_local)
            if s:
                s.status = status_local
                if pct_local is not None:
                    s.progress = max(0, min(100, int(pct_local)))
                db_local.commit()
        except Exception:
            try:
                db_local.rollback()
            except Exception:
                pass

    async with lock:
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, _sync_set, db, scan_id, status, pct)



# ---------------------------------------------------------------------------
# Public API used by routes
# ---------------------------------------------------------------------------
from typing import Coroutine, Any

def start_task(loop: asyncio.AbstractEventLoop, coro: Coroutine[Any, Any, Any], scan_id: int):
    task = loop.create_task(coro)
    TASKS[scan_id] = task

    def _done(_):
        TASKS.pop(scan_id, None)

    task.add_done_callback(_done)


def stop_task(scan_id: int):
    STOP_FLAGS[scan_id] = True
    t = TASKS.get(scan_id)
    if t and not t.done():
        t.cancel()


def get_progress(scan_id: int) -> int:
    return int(PROGRESS.get(scan_id, 0))


# ---------------------------------------------------------------------------
# Main scanner
# ---------------------------------------------------------------------------
async def run_scan(
    db: Session,
    scan_id: int,
    mode: str,
    base_url: str,
    payloads: Dict[str, List[str]] | None,
):
    """
    Main scanning coroutine.
    - Crawls same-origin URLs
    - Runs checks with bounded concurrency
    - Cooperatively handles cancellation
    - Updates DB + PROGRESS continuously
    - Emits WS events for progress & findings
    """
    try:
        PROGRESS[scan_id] = 1
        STOP_FLAGS[scan_id] = False
        await _set_status(db, scan_id, "running", pct=1)

        async with aiohttp.ClientSession(headers={"User-Agent": UA}, timeout=REQ_TIMEOUT) as session:
            # 1) Crawl
            urls = await _crawl(base_url, mode, session, scan_id)
            if STOP_FLAGS.get(scan_id):
                await _set_status(db, scan_id, "stopped")
                return
            
            if not urls:
                urls = [base_url]

            # One-time directory indexing probe (origin)
            try:
                for f in await check_dirindex(session, base_url, (payloads or {}).get("dir_index_paths")):
                    await _save_finding(db, scan_id, f)
            except Exception:
                pass

            # 2) Scan with bounded concurrency + ETA tracking
            sem = asyncio.Semaphore(8 if mode == "normal" else 16)
            tested = 0
            total = len(urls)
            PROGRESS_META[scan_id] = {
                "tested": 0,
                "total": total,
                "started_at": time.time(),
                "avg_sec_per_url": None,
                "eta_seconds": None,
            }

            last_t = time.monotonic()

            
            async def _scan_one(url: str):
                nonlocal tested, last_t
                if STOP_FLAGS.get(scan_id):
                    return
                async with sem:
                    try:
                        # Existing checks
                        for f in await check_xss(session, url, (payloads or {}).get("xss", [])):
                            await _save_finding(db, scan_id, f)
                        for f in await check_sqli(session, url, (payloads or {}).get("sqli", [])):
                            await _save_finding(db, scan_id, f)
                        for f in await check_lfi(session, url, (payloads or {}).get("lfi", [])):
                            await _save_finding(db, scan_id, f)
                        for f in await check_open_redirect(session, url):
                            await _save_finding(db, scan_id, f)

                        # New checks (safe, fast)
                        for f in await check_command_injection(session, url, (payloads or {}).get("cmdi") or (payloads or {}).get("cmd_injection")):
                            await _save_finding(db, scan_id, f)
                        for f in await check_ssti(session, url, (payloads or {}).get("ssti")):
                            await _save_finding(db, scan_id, f)
                        for f in await check_nosqli(session, url, (payloads or {}).get("nosqli")):
                            await _save_finding(db, scan_id, f)
                        for f in await check_cors(session, url):
                            await _save_finding(db, scan_id, f)
                        for f in await check_disclosure(session, url, (payloads or {}).get("disclosure_patterns")):
                            await _save_finding(db, scan_id, f)
                        for f in await check_headers(session, url):
                            await _save_finding(db, scan_id, f)
                        for f in await check_cookies(session, url):
                            await _save_finding(db, scan_id, f)
                    except Exception as e:
                        logging.debug(f"_scan_one error {url}: {e}")
                    finally:
                        tested += 1
                        # progress
                        pct = min(99, max(5, int((tested / max(1, total)) * 95)))
                        await _update_progress(db, scan_id, pct)

                        # ETA (EMA for stability)
                        now = time.monotonic()
                        delta = max(0.001, now - last_t)
                        last_t = now
                        meta = PROGRESS_META[scan_id]
                        prev = meta.get("avg_sec_per_url")
                        avg = delta if prev is None else (prev * 0.8 + delta * 0.2)
                        remain = max(0, total - tested)
                        eta = int(remain * avg)
                        meta.update({"tested": tested, "avg_sec_per_url": avg, "eta_seconds": eta})

                        # push progress event
                        try:
                            await EVENTS[scan_id].put(
                                {
                                    "type": "progress",
                                    "scan_id": scan_id,
                                    "tested": tested,
                                    "total": total,
                                    "progress": pct,
                                    "eta_seconds": eta,
                                    "ts": time.time(),
                                }
                            )
                        except Exception:
                            pass


            await asyncio.gather(*[asyncio.create_task(_scan_one(u)) for u in urls])

        # finished
        if STOP_FLAGS.get(scan_id):
            await _set_status(db, scan_id, "stopped")
        else:
            await _update_progress(db, scan_id, 100)
            meta = PROGRESS_META.get(scan_id)
            if meta:
                meta["eta_seconds"] = 0
            await _set_status(db, scan_id, "done", pct=100)

    except asyncio.CancelledError:
        logging.info(f"[scan {scan_id}] cancelled")
        await _set_status(db, scan_id, "stopped")
        raise
    except Exception as e:
        logging.exception(f"[scan {scan_id}] failed: {e}")
        PROGRESS[scan_id] = 0
        await _set_status(db, scan_id, "error", pct=0)


# ---------------------------------------------------------------------------
# Summary builder
# ---------------------------------------------------------------------------
def compute_summary(db: Session, scan_id: int) -> dict:
    rows: List[Finding] = db.query(Finding).filter(Finding.scan_id == scan_id).all()
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    weights = {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0.5}
    by_category: Dict[str, dict] = {}
    by_confidence = {"confirmed": 0, "potential": 0, "info": 0}
    score = 0.0

    for r in rows:
        lvl = (r.severity or "info").lower()
        if lvl not in counts:
            lvl = "info"
        counts[lvl] += 1
        cat = r.category or "security"
        conf = r.confidence or DEFAULT_CONFIDENCE.get(r.vuln_type, "potential")
        by_confidence[conf] = by_confidence.get(conf, 0) + 1
        c = by_category.setdefault(cat, {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
        c["total"] += 1
        c[lvl] += 1
        # Risk score = security weaknesses only: observations and performance / load results don't raise it.
        if cat in ("security", "infra") and conf != "info":
            score += weights[lvl]

    label = "critical" if score >= 20 else "high" if score >= 10 else "medium" if score >= 5 else "low" if score >= 1 else "info"
    return {"scan_id": scan_id, "counts": counts, "score": score, "severity": label,
            "by_category": by_category, "by_confidence": by_confidence}


# ===================== Added Helpers & New Checks (non-destructive) =====================

# Lightweight content similarity (simhash) to reduce noisy duplicates (optional use)
import html as _html_mod
import hashlib

def _tokens__ss(t: str):
    return re.findall(r"[a-z0-9]{3,}", (t or "").lower())

def _simhash__ss(text: str, bits: int = 64) -> int:
    if not text: return 0
    vec = [0]*bits
    for tok in _tokens__ss(text):
        h = int(hashlib.blake2b(tok.encode(), digest_size=8).hexdigest(), 16)
        for i in range(bits):
            vec[i] += 1 if ((h >> i) & 1) else -1
    out = 0
    for i,v in enumerate(vec):
        if v > 0: out |= (1 << i)
    return out

def _hamming__ss(a: int, b: int) -> int:
    return (a ^ b).bit_count()

# cache per scan to drop near-duplicate evidences
SEEN_EVIDENCE_SIGS: Dict[int, set[int]] = defaultdict(set)

def _should_keep(scan_id: int, evidence: str, threshold: int = 6) -> bool:
    h = _simhash__ss(evidence)
    seen = SEEN_EVIDENCE_SIGS.setdefault(scan_id, set())
    for old in list(seen):
        if _hamming__ss(h, old) <= threshold:
            return False
    seen.add(h)
    if len(seen) > 2048:
        # bound memory
        for _ in range(len(seen)-2048):
            try: seen.pop()
            except KeyError: break
    return True


# ---------- New Checks (safe, WAF-friendly) ----------

# REPLACE existing check_command_injection with this
async def check_command_injection(session, url, payloads: List[str] | None) -> List[FindingObj]:
    out: List[FindingObj] = []
    params = dict(parse_qsl(urlparse(url).query, keep_blank_values=True))
    keys = list(params.keys()) if params else ["cmd", "file", "q", "exec"]
    markers = (payloads or []) or [";echo-ci-probe-123;", "&&echo-ci-probe-123", "|echo-ci-probe-123|"]

    for k in keys:
        for pl in markers:
            test = _set_param(url, k, pl)
            try:
                # reuse passed session (do NOT create new one here)
                status, text, final = await _fetch_text(session, test)
                if status and "ci-probe-123" in (text or ""):
                    out.append(
                        FindingObj(
                            vuln_type="Command Injection",
                            severity="high",
                            proof_url=final,
                            payload=pl,
                            evidence=f"param={k} marker reflected",
                        )
                    )
                    break
            except Exception:
                continue
        if out:
            break
    return out



async def check_ssti(session, url, payloads: List[str] | None) -> List[FindingObj]:
    out: List[FindingObj] = []
    params = dict(parse_qsl(urlparse(url).query, keep_blank_values=True)) or {"q": ""}
    k = next(iter(params.keys()))
    probes = (payloads or []) or ["{{7*7}}","${{7*7}}","#{7*7}"]
    for pl in probes:
        test = _set_param(url, k, pl)
        status, text, final = await _fetch_text(session, test)
        if status == 0: 
            continue
        # evaluated result appears; literal payload not present (heuristic)
        if "49" in text and pl not in text:
            out.append(FindingObj("SSTI", "high", final, pl, "template expression evaluated (49)"))
            break
        if re.search(r"(TemplateSyntaxError|UndefinedError|Thymeleaf|Handlebars|Jinja2|Mustache)", text, re.I):
            out.append(FindingObj("SSTI", "medium", final, pl, "template engine error signature"))
            break
    return out


async def check_nosqli(session, url, payloads: List[str] | None) -> List[FindingObj]:
    out: List[FindingObj] = []
    params = dict(parse_qsl(urlparse(url).query, keep_blank_values=True)) or {"u": "admin"}
    k = next(iter(params.keys()))
    base_status, base_text, _ = await _fetch_text(session, url)
    base_len = len(base_text)
    probes = (payloads or []) or ["admin' || '1'=='1", "%7B%22%24ne%22%3Anull%7D"]
    for pl in probes:
        test = _set_param(url, k, pl)
        status, text, final = await _fetch_text(session, test)
        if status == 0:
            continue
        if status == base_status and abs(len(text) - base_len) > int(0.15 * (base_len + 1)):
            out.append(FindingObj("NoSQL Injection", "high", final, pl, f"response length divergence {base_len}->{len(text)}"))
            break
        if re.search(r"(MongoError|E11000|BSON|Cast to ObjectId failed)", text, re.I):
            out.append(FindingObj("NoSQL Injection", "medium", final, pl, "NoSQL error signature"))
            break
    return out


async def check_cors(session, url) -> List[FindingObj]:
    out: List[FindingObj] = []
    try:
        async with session.get(url, headers={"Origin": "https://evil.example"}, allow_redirects=False) as r:
            aco = r.headers.get("Access-Control-Allow-Origin", "")
            acc = r.headers.get("Access-Control-Allow-Credentials", "")
            if aco == "*" and acc.lower() == "true":
                out.append(FindingObj("CORS Misconfig", "high", str(r.url), "", "ACA-Origin:* with Credentials:true"))
            elif aco == "https://evil.example":
                out.append(FindingObj("CORS Misconfig", "medium", str(r.url), "", "Reflected Origin allowed"))
    except Exception:
        pass
    return out


async def check_disclosure(session, url, patterns: List[str] | None) -> List[FindingObj]:
    out: List[FindingObj] = []
    pats = (patterns or []) or [
        # (were double-escaped — r"\\s" is a literal backslash — so they never matched)
        r"AKIA[0-9A-Z]{16}",
        r"BEGIN\s+(RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY",
        r"(?i)\b(db_)?password\s*[:=]\s*['\"][^'\"]{4,}",
        r"(?i)api[_-]?key\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}",
        r"(?i)\bsecret\s*[:=]\s*['\"][^'\"]{8,}"
    ]
    try:
        status, text, final = await _fetch_text(session, url)
        if status == 0:
            return out
        for p in pats:
            m = re.search(p, text)
            if m:
                out.append(FindingObj("Sensitive Info Disclosure", "high", final, "", f"pattern: {p}"))
    except Exception:
        pass
    return out


async def check_headers(session, url) -> List[FindingObj]:
    out: List[FindingObj] = []
    REQUIRED = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
    ]
    try:
        async with session.get(url, allow_redirects=True) as r:
            missing = [h for h in REQUIRED if not r.headers.get(h)]
            if missing:
                sev = "low" if len(missing) <= 2 else "medium"
                out.append(FindingObj("Security Headers", sev, str(r.url), "", "missing: " + ", ".join(missing)))
    except Exception:
        pass
    return out


async def check_cookies(session, url) -> List[FindingObj]:
    out: List[FindingObj] = []
    try:
        async with session.get(url, allow_redirects=True) as r:
            for raw in r.headers.getall("Set-Cookie", []):
                name = raw.split("=",1)[0]
                low = raw.lower()
                issues = []
                if "httponly" not in low: issues.append("HttpOnly")
                if "secure" not in low and url.lower().startswith("https"): issues.append("Secure")
                if "samesite" not in low: issues.append("SameSite")
                if issues:
                    out.append(FindingObj("Insecure Cookie", "low", str(r.url), "", f"{name}: missing " + ", ".join(issues)))
    except Exception:
        pass
    return out


async def check_dirindex(session, origin_url: str, paths: List[str] | None) -> List[FindingObj]:
    out: List[FindingObj] = []
    base = urlparse(origin_url)
    pths = (paths or []) or ["/","/assets/","/backup/","/backups/","/old/","/logs/","/.git/","/.svn/"]
    for p in pths:
        target = urlunparse((base.scheme, base.netloc, p, "", "", ""))
        try:
            async with session.get(target, allow_redirects=True) as r:
                text = await r.text(errors="ignore")
                if r.status == 200 and re.search(r"Index of /|Directory listing for|<title>Index of", text, re.I):
                    out.append(FindingObj("Directory Indexing", "medium", str(r.url), "", "directory listing signature"))
        except Exception:
            continue
    return out