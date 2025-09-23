# tests/test_xss_module.py
import pytest
import asyncio
from scanner.models import xss

class DummyResp:
    def __init__(self, text, status=200, headers=None):
        self._text = text
        self.status = status
        self.headers = headers or {"Content-Type": "text/html"}

    async def text(self, errors='ignore'):
        return self._text

class DummySession:
    def __init__(self, mapping):
        self.mapping = mapping

    async def get(self, url, headers=None, timeout=None):
        # Return a dummy response where a payload occurs if URL contains 'XSS_PAYLOAD'
        if "XSS_PAYLOAD" in url:
            return DummyContext(DummyResp("<html>...XSS_PAYLOAD...</html>"))
        return DummyContext(DummyResp("<html>No payload</html>"))

class DummyContext:
    def __init__(self, resp):
        self.resp = resp
    async def __aenter__(self):
        return self.resp
    async def __aexit__(self, exc_type, exc, tb):
        return False

@pytest.mark.asyncio
async def test_reflected_xss_found():
    session = DummySession({})
    payloads = ["XSS_PAYLOAD"]
    findings = await xss.test_reflected_xss(session, "https://example.com/page", payloads)
    assert isinstance(findings, list)
    assert len(findings) == 1
    assert findings[0]["vuln_type"] == "XSS"
