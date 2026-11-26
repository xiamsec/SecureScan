# scanner/suite.py
# Test Configuration runs: only the selected categories, each check once.
# Reuses core: crawler, existing checks, _save_finding / progress / status,
# the per-scan EVENTS queue (WebSocket) and STOP_FLAGS (Cancel).
#
# Live events (besides core's "progress" / "finding"):
#   {"type": "category", "category": id, "status": queued|running|done|skipped|stopped|error, "findings": n}
#   {"type": "metric", "kind": "perf"|"vitals"|"load", ...}   {"type": "load_step", ...}   {"type": "load_info", ...}
from __future__ import annotations

import asyncio
import json
import logging
import random
import re
import time
from typing import Dict, List
from urllib.parse import urlparse

import aiohttp
from sqlalchemy.orm import Session

from scanner import core, perf_checks, site_checks
from scanner.catalog import CATEGORY_IDS, OWASP, selected_checks
from scanner.core import (EVENTS, PROGRESS_META, REQ_TIMEOUT, STOP_FLAGS, UA, FindingObj, _crawl, _save_finding,
                          _set_status, _update_progress)
from scanner.probe import Probe, fetch

WEIGHTS = {"security": 0.45, "infra": 0.15, "performance": 0.25, "load": 0.6}

# Existing per-URL checks in core: check id → (function, payload key)
PAGE_CHECKS = {
    "xss": (core.check_xss, "xss"), "sqli": (core.check_sqli, "sqli"), "lfi": (core.check_lfi, "lfi"),
    "open_redirect": (core.check_open_redirect, None), "cmdi": (core.check_command_injection, "cmd_injection"),
    "ssti": (core.check_ssti, "ssti"), "nosqli": (core.check_nosqli, "nosqli"), "cors": (core.check_cors, None),
    "disclosure": (core.check_disclosure, "disclosure_patterns"), "headers": (core.check_headers, None),
    "session": (core.check_cookies, None),
}

ADVICE = [
    (r"Exposed file|Directory Indexing", "Block private files and folders in the web server (deny dotfiles, backups, source, logs)."),
    (r"TLS certificate|No HTTPS|not served over HTTPS", "Fix HTTPS: valid certificate, renew before expiry, serve everything over https://."),
    (r"HTTP not redirected|Temporary HTTP", "Redirect every http:// request to https:// with a 301."),
    (r"Outdated TLS|Weak TLS", "Allow only TLS 1.2 / 1.3 with modern ciphers."),
    (r"Security Headers|HSTS", "Add HSTS, CSP, X-Content-Type-Options, X-Frame-Options and Referrer-Policy headers."),
    (r"Insecure Cookie", "Set HttpOnly, Secure and SameSite on session cookies."),
    (r"Version disclosure", "Hide server and PHP versions (server_tokens off; expose_php = Off)."),
    (r"Admin|Debug endpoint|Database tool", "Put admin, debug and database tools behind login, IP allow-list or VPN."),
    (r"SPF|DMARC|CAA", "Add SPF, DMARC (and CAA) DNS records."),
    (r"Mixed content", "Load every script, style and image over https://."),
    (r"firewall|WAF", "Turn on a web application firewall (e.g. Cloudflare managed rules)."),
    (r"Slow Time to First Byte|Server processing", "Cut server time: page / query caching, indexes, OPcache, fewer queries per page."),
    (r"not compressed", "Enable gzip / brotli for HTML, CSS, JS, JSON and SVG."),
    (r"not cached long", "Serve static files with Cache-Control: max-age ≥ 7 days (use versioned file names)."),
    (r"Large images|older formats|without width", "Resize and convert images to WebP/AVIF; set width/height; lazy-load below the fold."),
    (r"not minified", "Minify CSS and JavaScript in the build."),
    (r"Core Web Vitals", "Improve LCP (faster server, preload hero image), CLS (reserve space) and TBT (less JS)."),
    (r"HTTP/2|Keep-alive", "Enable HTTP/2 and keep-alive on the web server / CDN."),
    (r"Page weight", "Reduce page weight: fewer and smaller files, defer non-critical JS."),
]
# Issues that come from shared layout / server config — one finding for all pages.
# (Injection findings are never merged: each vulnerable URL matters.)
SITE_WIDE = {"Security Headers", "Insecure Cookie", "CORS Misconfig", "Login form over plain HTTP",
             "Login form posts to HTTP", "Password sent in URL"}
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class Ctx:
    def __init__(self, db: Session, scan_id: int, base_url: str, mode: str, categories: List[str], payloads: dict, options: dict):
        self.db, self.scan_id, self.base_url, self.mode = db, scan_id, base_url, mode
        # Run order: load last, so its traffic can't distort the other measurements.
        self.categories = [c for c in ("security", "infra", "performance", "load") if c in categories]
        self.payloads, self.options = payloads or {}, options or {}
        p = urlparse(base_url)
        self.scheme, self.host, self.netloc = p.scheme, p.hostname or "", p.netloc
        self.origin = f"{p.scheme}://{p.netloc}"
        # A site in a sub-folder (http://host/shop/): file / admin / robots probes go under it, not the host root.
        self.site_root = self.origin + p.path.rstrip("/")
        self.https_port = (p.port or 443) if p.scheme == "https" else None
        self.checks = selected_checks(self.categories)
        self.ua = UA
        self.host_header = (self.options.get("load") or {}).get("host_header", "") or self.options.get("host_header", "")
        self.session: aiohttp.ClientSession | None = None
        self.home: Probe | None = None
        self.soft404: Probe | None = None
        self.sitemap: Probe | None = None
        self.pages: Dict[str, Probe] = {}
        self.load_paths: List[str] = []
        self.load_base = self.origin
        self.frac = {c: 0.0 for c in self.categories}
        self.counts = {c: 0 for c in self.categories}
        self.ran: set = set()
        self.saved: List[FindingObj] = []
        self.dupes: Dict[tuple, list] = {}   # site-wide issue → [first finding, pages seen]
        self._last_pct = 0

    def stopped(self) -> bool:
        return bool(STOP_FLAGS.get(self.scan_id))

    async def emit(self, evt: dict):
        try:
            await EVENTS[self.scan_id].put({**evt, "scan_id": self.scan_id, "ts": time.time()})
        except Exception:
            logging.debug("emit failed")

    async def sub_progress(self, cat: str, frac: float):
        if cat in self.frac:
            self.frac[cat] = max(self.frac[cat], min(1.0, frac))
        total_w = sum(WEIGHTS[c] for c in self.categories) or 1
        pct = int(2 + 97 * sum(WEIGHTS[c] * self.frac[c] for c in self.categories) / total_w)
        if pct > self._last_pct:
            self._last_pct = pct
            await _update_progress(self.db, self.scan_id, min(99, pct))

    async def status(self, cat: str, status: str):
        PROGRESS_META[self.scan_id].setdefault("categories", {})[cat] = status
        await self.emit({"type": "category", "category": cat, "status": status, "findings": self.counts.get(cat, 0)})

    async def save(self, check_id: str, findings: List[FindingObj], category: str = ""):
        meta = self.checks.get(check_id, {})
        for f in findings:
            f.category = f.category or category or meta.get("category") or "security"
            # The same issue on every page (shared header / login modal / missing headers): file it once.
            sig = (f.category, f.vuln_type, f.payload, re.sub(r"https?://\S+", "", f.evidence))
            if f.vuln_type in SITE_WIDE and sig in self.dupes:
                self.dupes[sig][1] += 1
                continue
            self.dupes[sig] = [f, 1]
            if meta.get("owasp") and "[OWASP" not in f.evidence:
                f.evidence = f"{f.evidence} [OWASP {OWASP.get(meta['owasp'], meta['owasp'])}]"
            await _save_finding(self.db, self.scan_id, f)
            self.saved.append(f)
            self.counts[f.category] = self.counts.get(f.category, 0) + 1

    def want(self, check_id: str, category: str) -> bool:
        """Selected, owned by this category, not run yet."""
        meta = self.checks.get(check_id)
        if not meta or meta["category"] != category or check_id in self.ran:
            return False
        self.ran.add(check_id)
        return True


async def _guard(ctx: Ctx, check_id: str, coro):
    try:
        return await coro
    except Exception as e:
        logging.exception(f"[scan {ctx.scan_id}] check {check_id} failed: {e}")
        return []


async def _discover(ctx: Ctx):
    s = ctx.session
    ctx.home = await fetch(s, ctx.base_url, max_bytes=2_000_000)
    ctx.soft404 = await fetch(s, f"{ctx.site_root}/securescan-missing-{random.randint(100000, 999999)}", max_bytes=300_000)
    ctx.sitemap = await fetch(s, ctx.site_root + "/sitemap.xml", max_bytes=3_000_000)
    urls = await _crawl(ctx.base_url, ctx.mode, s, ctx.scan_id) if {"security", "performance", "infra", "load"} & set(ctx.categories) else []
    sem = asyncio.Semaphore(8)

    async def get(u):
        async with sem:
            ctx.pages[u] = await fetch(s, u, max_bytes=2_000_000)

    inside = [u for u in urls if u.startswith(ctx.site_root)] or [ctx.base_url]  # not other sites on the same host
    await asyncio.gather(*(get(u) for u in inside[:150]))
    hosts = {ctx.netloc, ctx.host_header} - {""}
    sitemap_paths = []
    if ctx.sitemap and ctx.sitemap.status == 200:
        for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", ctx.sitemap.text)[:2000]:
            u = urlparse(loc)
            if (u.netloc in hosts or not u.netloc) and (u.path or "/").startswith(urlparse(ctx.site_root).path or "/"):
                sitemap_paths.append((u.path or "/") + (f"?{u.query}" if u.query else ""))
    page_paths = [(urlparse(u).path or "/") + (f"?{urlparse(u).query}" if urlparse(u).query else "")
                  for u, p in ctx.pages.items() if p.status == 200 and p.is_html]
    first = urlparse(ctx.base_url).path or "/"
    seen, paths = set(), []
    for p in [first] + page_paths + sitemap_paths:
        if p not in seen:
            seen.add(p)
            paths.append(p)
    ctx.load_paths = paths[:400]


async def _security(ctx: Ctx):
    cat = "security"
    origin_checks = [("exposure", lambda: _exposure(ctx)), ("http_methods", lambda: site_checks.check_http_methods(ctx)),
                     ("access_control", lambda: site_checks.check_access_control(ctx)), ("cve", lambda: site_checks.check_cve(ctx))]
    for cid, fn in origin_checks:
        if ctx.stopped():
            return
        if ctx.want(cid, cat):
            await ctx.save(cid, await _guard(ctx, cid, fn()))
    await ctx.sub_progress(cat, 0.15)
    page_ids = [cid for cid in PAGE_CHECKS if ctx.checks.get(cid, {}).get("category") == cat and cid not in ctx.ran]
    want_pages = {cid for cid in ("csrf", "auth", "ssrf", "disclosure") if ctx.checks.get(cid, {}).get("category") == cat}
    if want_pages:
        for f in await _guard(ctx, "pages", site_checks.check_pages(_PagesView(ctx, want_pages))):
            cid = ("csrf" if "CSRF" in f.vuln_type else "ssrf" if "SSRF" in f.vuln_type
                   else "auth" if re.search(r"Login|Password", f.vuln_type) else "disclosure")
            await ctx.save(cid, [f])
        ctx.ran |= (want_pages - {"disclosure"})  # core's disclosure check still runs per page below
    urls = list(ctx.pages) or [ctx.base_url]
    sem = asyncio.Semaphore(8 if ctx.mode == "normal" else 16)
    done = 0
    PROGRESS_META[ctx.scan_id].update({"tested": 0, "total": len(urls), "started_at": time.time()})

    async def one(u):
        nonlocal done
        if ctx.stopped():
            return
        async with sem:
            for cid in page_ids:
                fn, key = PAGE_CHECKS[cid]
                args = (ctx.session, u) if key is None else (ctx.session, u, ctx.payloads.get(key) or ([] if cid in ("xss", "sqli", "lfi") else None))
                await ctx.save(cid, await _guard(ctx, cid, fn(*args)))
        done += 1
        PROGRESS_META[ctx.scan_id]["tested"] = done
        await ctx.sub_progress(cat, 0.15 + 0.85 * done / len(urls))

    await asyncio.gather(*(one(u) for u in urls))
    ctx.ran |= set(page_ids)


class _PagesView:
    """check_pages reads ctx.checks to know which page checks to run — give it only this category's."""

    def __init__(self, ctx: Ctx, wanted: set):
        self._ctx, self.checks = ctx, wanted

    def __getattr__(self, name):
        return getattr(self._ctx, name)


async def _exposure(ctx: Ctx) -> List[FindingObj]:
    found = await site_checks.check_sensitive_files(ctx)
    found += await core.check_dirindex(ctx.session, ctx.base_url, ctx.payloads.get("dir_index_paths"))
    return found


async def _infra(ctx: Ctx):
    cat = "infra"
    steps = [("tls_cert", site_checks.check_tls_cert), ("https_redirect", site_checks.check_https_redirect),
             ("tls_config", site_checks.check_tls_config), ("dns", site_checks.check_dns), ("version", site_checks.check_version),
             ("exposure", _exposure), ("access_control", site_checks.check_access_control),
             ("robots_sitemap", site_checks.check_robots_sitemap), ("cdn", site_checks.check_cdn), ("misconfig", site_checks.check_misconfig)]
    for i, (cid, fn) in enumerate(steps):
        if ctx.stopped():
            return
        if ctx.want(cid, cat):
            await ctx.save(cid, await _guard(ctx, cid, fn(ctx)))
        await ctx.sub_progress(cat, (i + 1) / (len(steps) + 2))
    # Header / cookie flags on the home page only when Security (per page) isn't selected.
    for cid in ("headers", "session"):
        if ctx.want(cid, cat):
            fn, _ = PAGE_CHECKS[cid]
            await ctx.save(cid, await _guard(ctx, cid, fn(ctx.session, ctx.base_url)))
    if ctx.want("infra_recommendations", cat):
        await ctx.save("infra_recommendations", _recommend(ctx, ("infra", "security"), "Configuration recommendations"), cat)


async def _performance(ctx: Ctx):
    cat = "performance"
    found = await _guard(ctx, "performance", perf_checks.run_performance(ctx))
    await ctx.save("ttfb", found, cat)
    if "perf_recommendations" in ctx.checks:
        await ctx.save("perf_recommendations", _recommend(ctx, ("performance",), "Performance recommendations"), cat)


def _recommend(ctx: Ctx, cats, title) -> List[FindingObj]:
    issues = sorted((f for f in ctx.saved if f.category in cats and f.severity != "info" and f.confidence != "info"),
                    key=lambda f: SEV_RANK.get(f.severity, 5))
    tips, seen = [], set()
    for f in issues:
        for rx, tip in ADVICE:
            if tip not in seen and re.search(rx, f.vuln_type, re.I):
                seen.add(tip)
                tips.append(f"{len(tips) + 1}. {tip} ({f.severity})")
    body = " ".join(tips[:8]) if tips else "No configuration problems found in the selected checks."
    return [FindingObj(title, "info", ctx.base_url, "", body, category=cats[0], confidence="info")]


async def _load(ctx: Ctx):
    from scanner.load_engine import run_load
    opts = dict(ctx.options.get("load") or {})
    if ctx.host_header:
        opts["host_header"] = ctx.host_header
    found = await _guard(ctx, "load", run_load(ctx, opts))
    await ctx.save("load_capacity", found, "load")


async def _note_repeats(ctx: Ctx):
    """'seen on N pages' on the findings that were filed once for many pages."""
    from database.models import Finding
    for f, n in ctx.dupes.values():
        if n < 2:
            continue
        row = (ctx.db.query(Finding).filter(Finding.scan_id == ctx.scan_id, Finding.vuln_type == f.vuln_type,
                                             Finding.proof_url == f.proof_url, Finding.payload == f.payload).first())
        if row:
            row.evidence = f"{row.evidence} · seen on {n} pages"
    try:
        ctx.db.commit()
    except Exception:
        ctx.db.rollback()


RUNNERS = {"security": _security, "infra": _infra, "performance": _performance, "load": _load}


async def run_test_suite(db: Session, scan_id: int, mode: str, base_url: str, categories: List[str],
                         payloads: dict | None, options: dict | None):
    ctx = Ctx(db, scan_id, base_url, mode, categories, payloads or {}, options or {})
    try:
        STOP_FLAGS[scan_id] = False
        PROGRESS_META[scan_id] = {"tested": 0, "total": 0, "eta_seconds": None, "categories": {}}
        await _set_status(db, scan_id, "running", pct=1)
        for c in CATEGORY_IDS:
            await ctx.status(c, "queued" if c in ctx.categories else "skipped")
        headers = {"User-Agent": UA}
        if ctx.host_header:  # LAN test: the server's IP in the URL, the real domain as Host
            headers.update({"Host": ctx.host_header, "X-Forwarded-Proto": "https"})
        connector = aiohttp.TCPConnector(ssl=False if ctx.host_header else None)
        async with aiohttp.ClientSession(headers=headers, timeout=REQ_TIMEOUT, connector=connector,
                                         cookie_jar=aiohttp.CookieJar(unsafe=True)) as session:
            ctx.session = session
            await _discover(ctx)
            for cat in ctx.categories:  # load last (order of CATEGORY_IDS)
                if ctx.stopped():
                    await ctx.status(cat, "stopped")
                    continue
                await ctx.status(cat, "running")
                try:
                    await RUNNERS[cat](ctx)
                    ctx.frac[cat] = 1.0
                    await ctx.status(cat, "stopped" if ctx.stopped() else "done")
                except Exception as e:
                    logging.exception(f"[scan {scan_id}] {cat} failed: {e}")
                    await ctx.status(cat, "error")
                await ctx.sub_progress(cat, 1.0)
        await _note_repeats(ctx)
        if ctx.stopped():
            await _set_status(db, scan_id, "stopped")
        else:
            await _update_progress(db, scan_id, 100)
            PROGRESS_META[scan_id]["eta_seconds"] = 0
            await _set_status(db, scan_id, "done", pct=100)
        await ctx.emit({"type": "done", "status": "stopped" if ctx.stopped() else "done"})
    except asyncio.CancelledError:
        await _set_status(db, scan_id, "stopped")
        raise
    except Exception as e:
        logging.exception(f"[scan {scan_id}] suite failed: {e}")
        await _set_status(db, scan_id, "error", pct=0)
    finally:
        try:
            db.close()
        except Exception:
            pass
