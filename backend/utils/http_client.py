import asyncio
import aiohttp
from typing import Callable, Any

async def fetch_with_retries(session: aiohttp.ClientSession, method: str, url: str, **kwargs) -> Any:
    retries = kwargs.pop("retries", 2)
    backoff = kwargs.pop("backoff", 0.4)
    for attempt in range(retries + 1):
        try:
            async with session.request(method, url, **kwargs) as r:
                return r
        except (aiohttp.ClientError, asyncio.TimeoutError):
            if attempt == retries:
                raise
            await asyncio.sleep(backoff * (2 ** attempt))