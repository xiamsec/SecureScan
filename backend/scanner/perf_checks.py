# scanner/perf_checks.py
# Performance & Optimization category. Read-only GETs: a few timed samples per
# page, one download of each static file, optional lab Core Web Vitals.
from __future__ import annotations

import asyncio
import gzip
import re
import socket
import ssl
import statistics
import zlib
from typing import Dict, List, Tuple
from urllib.parse import urljoin, urlparse

import aiohttp
from bs4 import BeautifulSoup

from config.settings import settings
from scanner.core import FindingObj
from scanner.probe import Probe, fetch
from scanner import web_vitals

TEXT_TYPES = ("text/html", "text/css", "javascript", "application/json", "image/svg", "text/xml", "application/xml")


def F(vuln_type, severity, url, evidence, confidence="confirmed", payload=""):
    return FindingObj(vuln_type, severity, url, payload, evidence, category="performance", confidence=confidence)


def pct(values: List[float], q: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    return s[max(0, min(len(s) - 1, round(q / 100 * (len(s) - 1))))]


def ms(v: float) -> str:
    return f"{v * 1000:.0f} ms"


def _pick_pages(ctx, limit: int) -> List[str]:
    """Home first, then one page per shape (first path segment under the site root), then fill up to `limit`."""
    base_path = urlparse(ctx.site_root).path
    same = lambda a, b: a.rstrip("/") == b.rstrip("/")
    html = [u for u, p in ctx.pages.items() if p.status == 200 and p.is_html and not same(u, ctx.base_url)]
    shape = lambda u: (urlparse(u).path[len(base_path):].strip("/").split("/") or [""])[0] + ("?" if urlparse(u).query else "")
    picked, shapes = [ctx.base_url], set()
    for u in html:
        if len(picked) < limit and shape(u) not in shapes:
            shapes.add(shape(u))
            picked.append(u)
    for u in html:
        if len(picked) < limit and u not in picked:
            picked.append(u)
    return picked


def _assets(html: str, base: str) -> List[Tuple[str, str]]:
    soup = BeautifulSoup(html, "html.parser")
    out = []
    for l in soup.find_all("link", href=True):
        rel = " ".join(l.get("rel") or []).lower()
        if "stylesheet" in rel or "preload" in rel or "icon" in rel:
            out.append(("css" if "stylesheet" in rel else "other", urljoin(base, l["href"])))
    out += [("js", urljoin(base, s["src"])) for s in soup.find_all("script", src=True)]
    out += [("img", urljoin(base, i["src"])) for i in soup.find_all("img", src=True) if not i["src"].startswith("data:")]
    return out


def _decoded(p: Probe) -> bytes:
    enc = p.h("content-encoding")
    try:
        if enc == "gzip":
            return gzip.decompress(p.body)
        if enc == "deflate":
            return zlib.decompress(p.body)
    except (OSError, EOFError, zlib.error):  # truncated at the size cap
        try:
            return zlib.decompressobj(16 + zlib.MAX_WBITS if enc == "gzip" else zlib.MAX_WBITS).decompress(p.body)
        except zlib.error:
            pass
    return p.body if not enc else b""


def _alpn(host: str, port: int) -> str:
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    try:
        with socket.create_connection((host, port), timeout=8) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
            return ss.selected_alpn_protocol() or "http/1.1"
    except OSError:
        return ""


async def run_performance(ctx) -> List[FindingObj]:
    want = ctx.checks
    out: List[FindingObj] = []
    limit = 6 if ctx.mode == "normal" else 15
    pages = _pick_pages(ctx, limit)
    # Raw transfer sizes: no automatic decompression, gzip only (what the size numbers mean).
    async with aiohttp.ClientSession(headers={"User-Agent": ctx.ua, "Accept-Encoding": "gzip, deflate"},
                                     auto_decompress=False) as s:
        # ── 1. timed samples: 3 per page after a warm-up ──
        samples: Dict[str, List[Probe]] = {}
        for i, u in enumerate(pages):
            if ctx.stopped():
                return out
            await fetch(s, u, max_bytes=0)
            runs = [await fetch(s, u, max_bytes=4_000_000) for _ in range(3)]
            samples[u] = [r for r in runs if r.status == 200]
            ok = samples[u]
            await ctx.emit({"type": "metric", "kind": "perf", "url": u,
                            "ttfb_ms": round(pct([r.ttfb for r in ok], 50) * 1000) if ok else None,
                            "total_ms": round(pct([r.total for r in ok], 50) * 1000) if ok else None,
                            "status": runs[-1].status or runs[-1].error})
            await ctx.sub_progress("performance", (i + 1) / max(1, len(pages)) * 0.4)
        # ── 2. static files referenced by those pages ──
        refs: Dict[str, Tuple[str, str]] = {}
        page_assets: Dict[str, List[str]] = {}
        img_tags = {"no_size": 0, "total": 0, "lazy": 0}
        for u in pages:
            if not samples.get(u):
                continue
            html = _decoded(samples[u][0]).decode("utf-8", "replace")
            lst = _assets(html, u)
            page_assets[u] = [a for _, a in lst]
            for kind, a in lst:
                refs.setdefault(a, (kind, u))
            for img in BeautifulSoup(html, "html.parser").find_all("img"):
                img_tags["total"] += 1
                img_tags["no_size"] += not (img.get("width") and img.get("height"))
                img_tags["lazy"] += (img.get("loading") == "lazy")
        sem = asyncio.Semaphore(8)
        assets: Dict[str, Probe] = {}

        async def get_asset(a):
            async with sem:
                assets[a] = await fetch(s, a, max_bytes=8_000_000)

        await asyncio.gather(*(get_asset(a) for a in list(refs)[:120]))
        await ctx.sub_progress("performance", 0.6)

    first_party = lambda a: urlparse(a).netloc == ctx.netloc
    html_ttfb = [r.ttfb for v in samples.values() for r in v]
    html_total = [r.total for v in samples.values() for r in v]

    # ── TTFB per page / response times / slow endpoints ──
    if "ttfb" in want:
        for u, ok in samples.items():
            if not ok:
                out.append(F("Page failed during timing", "medium", u, "no 200 answer in 3 tries"))
                continue
            med = pct([r.ttfb for r in ok], 50)
            r_ = web_vitals.rate("ttfb", med * 1000)
            if r_ != "good":
                out.append(F("Slow Time to First Byte", "medium" if r_ == "poor" else "low", u,
                             f"TTFB median {ms(med)} (good ≤ 800 ms, poor > 1800 ms) over {len(ok)} requests"))
    if "response_times" in want and html_total:
        out.append(F("Response times", "info", ctx.base_url,
                     f"{len(html_total)} page requests: avg {ms(statistics.mean(html_total))}, median {ms(pct(html_total, 50))}, "
                     f"p95 {ms(pct(html_total, 95))}, max {ms(max(html_total))}; TTFB median {ms(pct(html_ttfb, 50))}", confidence="info"))
    if "slow_endpoints" in want and samples:
        ranked = sorted(((pct([r.ttfb for r in ok], 50), u) for u, ok in samples.items() if ok), reverse=True)[:5]
        out.append(F("Slowest pages", "info", ranked[0][1] if ranked else ctx.base_url,
                     "; ".join(f"{urlparse(u).path or '/'} {ms(t)}" for t, u in ranked), confidence="info"))

    # ── server / database time indicators ──
    if "backend_time" in want:
        static_ttfb = [p.ttfb for a, p in assets.items() if first_party(a) and p.status == 200]
        if html_ttfb and static_ttfb:
            gap = pct(html_ttfb, 50) - pct(static_ttfb, 50)
            sev = "medium" if gap > 0.6 else "low" if gap > 0.3 else "info"
            out.append(F("Server processing time", sev, ctx.base_url,
                         f"HTML pages take ~{ms(max(0, gap))} longer than static files (app code + database work per page)",
                         confidence="confirmed" if sev != "info" else "info"))
        st = {h for v in samples.values() for r in v for h in [r.h("server-timing")] if h}
        if st:
            out.append(F("Server-Timing reported", "info", ctx.base_url, "; ".join(sorted(st))[:300], confidence="info"))

    # ── page weight ──
    if "page_weight" in want:
        for u, lst in page_assets.items():
            html_size = samples[u][0].size if samples.get(u) else 0
            total = html_size + sum(assets[a].size for a in lst if a in assets)
            n = 1 + len(lst)
            sev = "medium" if total > 3_000_000 else "low" if total > 1_500_000 or n > 80 else "info"
            out.append(F("Page weight", sev, u, f"{total / 1024:.0f} KB transferred, {n} requests (HTML {html_size / 1024:.0f} KB)",
                         confidence="confirmed" if sev != "info" else "info"))

    # ── compression / caching / images / minification ──
    text_assets = [(a, p) for a, p in assets.items() if p.status == 200 and any(t in p.h("content-type") for t in TEXT_TYPES)]
    html_probes = [(u, v[0]) for u, v in samples.items() if v]
    if "compression" in want:
        plain = [a for a, p in text_assets + html_probes if p.size > 1024 and not p.h("content-encoding")]
        if plain:
            out.append(F("Text files not compressed", "medium", plain[0], f"{len(plain)} file(s) sent without gzip/brotli, e.g. "
                         + ", ".join(urlparse(a).path or a for a in plain[:5])))
    if "caching" in want:
        weak = []
        for a, p in assets.items():
            if p.status != 200 or not first_party(a):
                continue
            cc = p.h("cache-control").lower()
            m = re.search(r"max-age=(\d+)", cc)
            if "no-store" in cc or "no-cache" in cc or not (m and int(m.group(1)) >= 604_800 or p.h("expires")):
                weak.append(f"{urlparse(a).path} ({cc or 'no cache-control'})")
        if weak:
            out.append(F("Static files not cached long", "low", ctx.base_url,
                         f"{len(weak)} file(s) without a ≥ 7-day browser cache: " + "; ".join(weak[:5])))
    if "images" in want:
        imgs = [(a, p) for a, p in assets.items() if p.status == 200 and p.h("content-type").startswith("image/")]
        big = sorted(((p.size, a) for a, p in imgs if p.size > 200_000), reverse=True)
        if big:
            out.append(F("Large images", "low", big[0][1], f"{len(big)} image(s) over 200 KB: "
                         + ", ".join(f"{urlparse(a).path.rsplit('/', 1)[-1]} {sz // 1024} KB" for sz, a in big[:5])))
        legacy = [a for a, p in imgs if p.size > 100_000 and re.search(r"image/(jpe?g|png|gif)", p.h("content-type"))]
        if legacy:
            out.append(F("Images in older formats", "info", legacy[0], f"{len(legacy)} JPEG/PNG/GIF over 100 KB — WebP/AVIF are 25–50 % smaller",
                         confidence="info"))
        if img_tags["total"] and img_tags["no_size"]:
            out.append(F("Images without width/height", "low", ctx.base_url,
                         f"{img_tags['no_size']} of {img_tags['total']} <img> tags have no size — the page jumps while loading (CLS)"))
    if "minify" in want:
        loose = []
        for a, p in text_assets:
            if not first_party(a) or not re.search(r"(css|javascript)", p.h("content-type")):
                continue
            body = _decoded(p)
            if len(body) > 4000 and len(body) / (body.count(b"\n") + 1) < 120:
                loose.append(urlparse(a).path)
        if loose:
            out.append(F("CSS / JS not minified", "low", ctx.base_url, f"{len(loose)} file(s) look unminified: " + ", ".join(loose[:5])))

    # ── protocol / CDN delivery ──
    if "http_protocol" in want:
        if ctx.https_port:
            proto = await asyncio.get_running_loop().run_in_executor(None, _alpn, ctx.host, ctx.https_port)
            if proto and proto != "h2":
                out.append(F("HTTP/2 not enabled", "low", ctx.base_url, f"server negotiates {proto} only"))
            elif proto == "h2":
                out.append(F("HTTP/2 enabled", "info", ctx.base_url, "h2 negotiated" + (", HTTP/3 advertised" if "h3" in (ctx.home.h("alt-svc") if ctx.home else "") else ""),
                             confidence="info"))
        if any(r.h("connection").lower() == "close" for v in samples.values() for r in v):
            out.append(F("Keep-alive disabled", "low", ctx.base_url, "server closes the connection after each response"))
        edge = _edge_cache_summary(assets)
        if edge:
            out.append(F("CDN cache status (static files)", "info", ctx.base_url, edge, confidence="info"))
    await ctx.sub_progress("performance", 0.7)

    # ── Core Web Vitals (lab) ──
    if "web_vitals" in want:
        out += await _web_vitals(ctx, pages[: (2 if ctx.mode == "normal" else 4)])
    return out


def _edge_cache_summary(assets: Dict[str, Probe]) -> str:
    from collections import Counter
    c = Counter(p.h("cf-cache-status") or p.h("x-cache") for p in assets.values() if p.h("cf-cache-status") or p.h("x-cache"))
    return ", ".join(f"{k}: {v}" for k, v in c.most_common()) if c else ""


async def _web_vitals(ctx, pages: List[str]) -> List[FindingObj]:
    chrome = web_vitals.find_chrome(settings.CHROME_PATH)
    if not chrome:
        return [F("Core Web Vitals not measured", "info", ctx.base_url,
                  "no Chrome / Chromium found on the scanner machine — set CHROME_PATH in backend/.env", confidence="info")]
    out: List[FindingObj] = []
    runs = [(u, True) for u in pages] + [(pages[0], False)] if pages else []
    for i, (u, mobile) in enumerate(runs):
        if ctx.stopped():
            break
        v = await web_vitals.measure(chrome, u, mobile=mobile)
        await ctx.sub_progress("performance", 0.7 + 0.3 * (i + 1) / len(runs))
        label = "mobile, slow 4G" if mobile else "desktop"
        if not v or v.get("error"):
            out.append(F("Core Web Vitals failed", "info", u, f"{label}: {(v or {}).get('error', 'no result')}", confidence="info"))
            continue
        ratings = {k: web_vitals.rate(k, v.get(k, 0) or 0) for k in ("lcp", "cls", "fcp", "tbt")}
        worst = "poor" if "poor" in ratings.values() else "ni" if "ni" in ratings.values() else "good"
        sev = {"poor": "medium", "ni": "low", "good": "info"}[worst]
        await ctx.emit({"type": "metric", "kind": "vitals", "url": u, "device": label, **{k: v.get(k) for k in ("lcp", "cls", "fcp", "tbt", "ttfb", "load")}})
        out.append(F(f"Core Web Vitals ({label})", sev, u,
                     f"LCP {v.get('lcp', 0) / 1000:.2f} s ({ratings['lcp']}), CLS {v.get('cls', 0):.3f} ({ratings['cls']}), "
                     f"FCP {v.get('fcp', 0) / 1000:.2f} s, TBT {v.get('tbt', 0):.0f} ms ({ratings['tbt']}, lab proxy for INP), "
                     f"load {v.get('load', 0) / 1000:.1f} s, {v.get('requests', 0)} requests, {v.get('bytes', 0) / 1024:.0f} KB"
                     + (" — page load timed out" if v.get("timed_out") else ""),
                     confidence="confirmed" if sev != "info" else "info"))
    if out:
        out.append(F("INP needs real-user data", "info", ctx.base_url,
                     "Interaction to Next Paint is a field metric (real clicks). Lab TBT above is its proxy; "
                     "for field INP use Chrome UX Report / PageSpeed Insights or a RUM script.", confidence="info"))
    return out
