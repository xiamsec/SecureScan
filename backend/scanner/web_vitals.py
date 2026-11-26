# scanner/web_vitals.py
# Lab Core Web Vitals with a local headless Chrome over the DevTools protocol:
# LCP, CLS, FCP, TBT (Total Blocking Time — the lab stand-in for INP, which
# needs real user interactions), TTFB and load time. No browser → None.
from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import tempfile
from typing import Optional

import aiohttp

OBSERVER_JS = r"""
(() => {
  const v = window.__ssVitals = { lcp: 0, cls: 0, fcp: 0, tbt: 0 };
  try {
    new PerformanceObserver(l => { for (const e of l.getEntries()) v.lcp = e.startTime; })
      .observe({ type: 'largest-contentful-paint', buffered: true });
    new PerformanceObserver(l => { for (const e of l.getEntries()) if (!e.hadRecentInput) v.cls += e.value; })
      .observe({ type: 'layout-shift', buffered: true });
    new PerformanceObserver(l => { for (const e of l.getEntries()) if (e.name === 'first-contentful-paint') v.fcp = e.startTime; })
      .observe({ type: 'paint', buffered: true });
    new PerformanceObserver(l => { for (const e of l.getEntries()) v.tbt += Math.max(0, e.duration - 50); })
      .observe({ type: 'longtask', buffered: true });
  } catch (e) { v.error = String(e); }
})();
"""

READ_JS = """JSON.stringify(Object.assign({}, window.__ssVitals || {}, (() => {
  const n = performance.getEntriesByType('navigation')[0] || {};
  return { ttfb: n.responseStart || 0, load: n.loadEventEnd || 0, dom: n.domContentLoadedEventEnd || 0,
           requests: performance.getEntriesByType('resource').length + 1,
           bytes: performance.getEntriesByType('resource').reduce((s, r) => s + (r.transferSize || 0), n.transferSize || 0) };
})()))"""

# Lighthouse-like "slow 4G" mobile profile
MOBILE = {"width": 412, "height": 823, "deviceScaleFactor": 2.625, "mobile": True}
SLOW_4G = {"offline": False, "latency": 150, "downloadThroughput": 1_638_400 / 8, "uploadThroughput": 768_000 / 8}


def find_chrome(configured: Optional[str] = None) -> Optional[str]:
    cands = [configured, os.environ.get("CHROME_PATH"),
             "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
             "/Applications/Chromium.app/Contents/MacOS/Chromium",
             r"C:\Program Files\Google\Chrome\Application\chrome.exe"]
    for c in cands:
        if c and os.path.exists(c):
            return c
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"):
        p = shutil.which(name)
        if p:
            return p
    return None


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def measure(chrome: str, url: str, mobile: bool = True, timeout: float = 60) -> Optional[dict]:
    port = _free_port()
    profile = tempfile.mkdtemp(prefix="ss-chrome-")
    proc = await asyncio.create_subprocess_exec(
        chrome, "--headless=new", f"--remote-debugging-port={port}", f"--user-data-dir={profile}",
        "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--mute-audio", "about:blank",
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
    try:
        async with aiohttp.ClientSession() as http:
            for _ in range(60):
                try:
                    async with http.get(f"http://127.0.0.1:{port}/json/version") as r:
                        if r.status == 200:
                            break
                except aiohttp.ClientError:
                    pass
                await asyncio.sleep(0.25)
            async with http.put(f"http://127.0.0.1:{port}/json/new?about:blank") as r:
                target = await r.json(content_type=None)
            async with http.ws_connect(target["webSocketDebuggerUrl"], max_msg_size=0) as ws:
                ids = iter(range(1, 10_000))
                loaded = asyncio.Event()

                async def call(method, params=None):
                    i = next(ids)
                    await ws.send_str(json.dumps({"id": i, "method": method, "params": params or {}}))
                    while True:
                        msg = json.loads((await ws.receive()).data)
                        if msg.get("method") == "Page.loadEventFired":
                            loaded.set()
                        if msg.get("id") == i:
                            return msg.get("result", {})

                for m in ("Page.enable", "Runtime.enable", "Network.enable"):
                    await call(m)
                if mobile:
                    await call("Emulation.setDeviceMetricsOverride", MOBILE)
                    await call("Network.emulateNetworkConditions", SLOW_4G)
                    await call("Emulation.setCPUThrottlingRate", {"rate": 4})
                else:
                    await call("Emulation.setDeviceMetricsOverride", {"width": 1350, "height": 940, "deviceScaleFactor": 1, "mobile": False})
                await call("Network.setCacheDisabled", {"cacheDisabled": True})
                await call("Page.addScriptToEvaluateOnNewDocument", {"source": OBSERVER_JS})
                await call("Page.navigate", {"url": url})

                async def wait_load():
                    while not loaded.is_set():
                        msg = json.loads((await ws.receive()).data)
                        if msg.get("method") == "Page.loadEventFired":
                            loaded.set()
                try:
                    await asyncio.wait_for(wait_load(), timeout)
                except asyncio.TimeoutError:
                    pass
                await asyncio.sleep(3)  # LCP / CLS settle after load
                res = await call("Runtime.evaluate", {"expression": READ_JS, "returnByValue": True})
                val = json.loads(res.get("result", {}).get("value") or "{}")
                val["timed_out"] = not loaded.is_set()
                return val
    except Exception as e:
        return {"error": f"{e.__class__.__name__}: {e}"[:200]}
    finally:
        try:
            proc.kill()
            await proc.wait()
        except ProcessLookupError:
            pass
        shutil.rmtree(profile, ignore_errors=True)


def rate(metric: str, value: float) -> str:
    """good | ni (needs improvement) | poor — web.dev thresholds (TBT: Lighthouse)."""
    limits = {"lcp": (2500, 4000), "cls": (0.1, 0.25), "fcp": (1800, 3000), "tbt": (200, 600), "ttfb": (800, 1800)}
    good, poor = limits[metric]
    return "good" if value <= good else "ni" if value <= poor else "poor"
