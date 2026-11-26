# scanner/probe.py
# One timed HTTP request for the newer checks: status, headers, the first
# `max_bytes` of the body, TTFB and total time. Never raises.
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse

import aiohttp


@dataclass
class Probe:
    url: str
    status: int = 0
    headers: dict = field(default_factory=dict)   # lower-case keys
    set_cookies: list = field(default_factory=list)
    body: bytes = b""
    size: int = 0                                   # Content-Length, else bytes read
    ttfb: float = 0.0                               # seconds until headers arrived
    total: float = 0.0
    error: str = ""
    redirected: bool = False

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def h(self, name: str) -> str:
        return self.headers.get(name.lower(), "")

    @property
    def is_html(self) -> bool:
        return "html" in self.h("content-type")


async def fetch(session: aiohttp.ClientSession, url: str, *, method: str = "GET", headers: Optional[dict] = None,
                allow_redirects: bool = True, max_bytes: int = 262_144, timeout: float = 20) -> Probe:
    t0 = time.perf_counter()
    try:
        async with session.request(method, url, headers=headers, allow_redirects=allow_redirects,
                                   timeout=aiohttp.ClientTimeout(total=timeout)) as r:
            ttfb = time.perf_counter() - t0
            # content.read(n) returns what is buffered (can be < n): loop to the cap or the end of the body
            chunks, got = [], 0
            while got < max_bytes:
                chunk = await r.content.read(max_bytes - got)
                if not chunk:
                    break
                chunks.append(chunk)
                got += len(chunk)
            body = b"".join(chunks)
            total = time.perf_counter() - t0
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            size = int(hdrs.get("content-length") or 0) or len(body)
            return Probe(str(r.url), r.status, hdrs, r.headers.getall("Set-Cookie", []), body, size, ttfb, total,
                         redirected=bool(r.history))
    except Exception as e:  # timeouts, refused, TLS errors…
        return Probe(url, error=f"{e.__class__.__name__}: {e}"[:200], total=time.perf_counter() - t0)


def origin_of(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def host_of(url: str) -> str:
    return urlparse(url).hostname or ""


def is_ip(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False
