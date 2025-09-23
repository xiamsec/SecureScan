# backend/scanner/crawler.py
import aiohttp
import asyncio
from urllib.parse import urljoin, urlparse, urldefrag
import socket,ipaddress
from bs4 import BeautifulSoup
from typing import Set, List
import urllib.robotparser as robotparser
from config.settings import settings

# Helper: check if host resolves to private IP
def is_private_host(hostname: str) -> bool:
    try:
        # resolve all addresses
        infos = socket.getaddrinfo(hostname, None)
        for info in infos:
            addr = info[4][0]
            try:
                ip = ipaddress.ip_address(addr)
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                    return True
            except Exception:
                continue
        return False
    except Exception:
        # conservative: treat as private/unresolved -> True to block
        return True

def canonicalize(url: str) -> str:
    # remove fragment, normalize trailing slash
    url, _ = urldefrag(url)
    parsed = urlparse(url)
    scheme = parsed.scheme.lower() or "http"
    netloc = parsed.netloc.lower()
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    # remove default ports
    if netloc.endswith(":80") and scheme == "http":
        netloc = netloc[:-3]
    if netloc.endswith(":443") and scheme == "https":
        netloc = netloc[:-4]
    return f"{scheme}://{netloc}{path}{('?' + parsed.query) if parsed.query else ''}"

def host_is_private(hostname: str) -> bool:
    try:
        infos = socket.getaddrinfo(hostname, None)
        for info in infos:
            addr = info[4][0]
            ip = ipaddress.ip_address(addr)
            # treat link-local, loopback, private, reserved as private
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return True
        return False
    except Exception:
        # conservative block if cannot resolve
        return True


class Crawler:
    def __init__(self, base_url: str, app=None, max_depth: int = 2, concurrency: int = 8):
        self.base = base_url
        self.app = app
        self.max_depth = max_depth
        self.concurrency = concurrency
        self.seen: Set[str] = set()
        self.to_visit = asyncio.Queue()
        self.parsed_base = urlparse(base_url)
        self.robot = robotparser.RobotFileParser()
        self.robots_parsed = False

    async def fetch_robots(self):
        try:
            robots_url = f"{self.parsed_base.scheme}://{self.parsed_base.netloc}/robots.txt"
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=6)) as s:
                async with s.get(robots_url) as r:
                    if r.status == 200:
                        text = await r.text()
                        self.robot.parse(text.splitlines())
                        self.robots_parsed = True
        except Exception:
            self.robots_parsed = False

    def allowed_by_robots(self, url: str) -> bool:
        if not self.robots_parsed:
            return False  # conservative: if cannot fetch robots, disallow crawling by default
        return self.robot.can_fetch("*", url)

    async def start(self) -> List[str]:
        # base host sanity
        host = self.parsed_base.hostname
        if host_is_private(host):
            raise RuntimeError("Target resolves to private or loopback address; blocked.")
        await self.fetch_robots()
        await self.to_visit.put((canonicalize(self.base), 0))

        async def worker():
            session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=settings.HTTP_TIMEOUT_SECONDS))
            try:
                while True:
                    url, depth = await self.to_visit.get()
                    try:
                        if url in self.seen or depth > self.max_depth:
                            continue
                        if not self.allowed_by_robots(url):
                            continue
                        self.seen.add(url)
                        # fetch
                        async with session.get(url, allow_redirects=True, ssl=False) as resp:
                            # limit size
                            content = await resp.content.read(settings.MAX_RESPONSE_SIZE_BYTES + 1)
                            if len(content) > settings.MAX_RESPONSE_SIZE_BYTES:
                                continue
                            text = content.decode(errors="ignore")
                        # parse links only from same origin
                        soup = BeautifulSoup(text, "html.parser")
                        for a in soup.find_all("a", href=True):
                            href = a["href"].strip()
                            if not href:
                                continue
                            joined = urljoin(url, href)
                            parsed = urlparse(joined)
                            if parsed.scheme not in ("http", "https"):
                                continue
                            if parsed.netloc != self.parsed_base.netloc:
                                continue
                            c = canonicalize(joined)
                            if c not in self.seen:
                                await self.to_visit.put((c, depth + 1))
                    except Exception:
                        # swallow; continue crawling
                        pass
                    finally:
                        self.to_visit.task_done()
            finally:
                await session.close()

        workers = [asyncio.create_task(worker()) for _ in range(self.concurrency)]
        await self.to_visit.join()
        for w in workers:
            w.cancel()
        # return deterministic list sorted
        return sorted(self.seen)
