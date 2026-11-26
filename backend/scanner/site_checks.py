# scanner/site_checks.py
# New Security + Infrastructure checks for the Test Configuration suite.
# Every check is read-only: GET / HEAD / OPTIONS / TRACE and TLS handshakes only.
# No logins are attempted, no data is written, no internal hosts are probed.
#
# A check takes the scan context (scanner.suite.Ctx) and returns FindingObj list.
# Confidence: "confirmed" = observed directly, "potential" = an indicator that
# needs manual verification, "info" = an observation, not a weakness.
from __future__ import annotations

import asyncio
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import List, Optional, Tuple
from urllib.parse import parse_qsl, urljoin, urlparse

from bs4 import BeautifulSoup

from scanner import cve_checker, fingerprint
from scanner.core import DB_ERRORS, FindingObj
from scanner.probe import Probe, fetch, host_of, is_ip


def F(vuln_type, severity, url, evidence, confidence="confirmed", payload=""):
    return FindingObj(vuln_type, severity, url, payload, evidence, confidence=confidence)


def _similar_to_soft404(p: Probe, soft: Optional[Probe]) -> bool:
    """A catch-all page (the site's own 404 / home page served with 200)."""
    if not soft or soft.status != 200 or not p.is_html:
        return False
    a, b = len(p.body), len(soft.body)
    return abs(a - b) <= max(200, 0.08 * max(a, b))


# ── Sensitive files ───────────────────────────────────────────────────────────
SQL = rb"(CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL database dump)"
SENSITIVE = [
    # path, body signature (bytes regex), severity, label
    ("/.env", rb"(?m)^[A-Z][A-Z0-9_]{2,}=", "critical", "Environment file (.env)"),
    ("/.env.local", rb"(?m)^[A-Z][A-Z0-9_]{2,}=", "critical", "Environment file (.env.local)"),
    ("/.env.production", rb"(?m)^[A-Z][A-Z0-9_]{2,}=", "critical", "Environment file (.env.production)"),
    ("/.env.backup", rb"(?m)^[A-Z][A-Z0-9_]{2,}=", "critical", "Environment backup"),
    ("/.git/config", rb"\[core\]", "critical", "Git repository config"),
    ("/.git/HEAD", rb"^ref: refs/", "high", "Git repository (HEAD)"),
    ("/.svn/entries", rb"(?m)^(\d+|dir)\s*$", "high", "SVN metadata"),
    ("/.hg/hgrc", rb"\[paths\]", "high", "Mercurial config"),
    ("/.htpasswd", rb"(?m)^[^:\s<]+:[$\w./]{8,}", "critical", "Password file (.htpasswd)"),
    ("/.htaccess", rb"(RewriteEngine|Deny from|Require all|<IfModule)", "medium", ".htaccess rules"),
    ("/web.config", rb"<configuration", "medium", "IIS web.config"),
    ("/.DS_Store", rb"Bud1", "low", "macOS .DS_Store (lists file names)"),
    ("/.vscode/sftp.json", rb"\"(password|host)\"", "high", "Editor deploy settings"),
    ("/.idea/workspace.xml", rb"<project", "low", "IDE project file"),
    ("/id_rsa", rb"PRIVATE KEY", "critical", "Private SSH key"),
    ("/.ssh/id_rsa", rb"PRIVATE KEY", "critical", "Private SSH key"),
    ("/composer.json", rb"\"require\"", "low", "composer.json (dependency list)"),
    ("/composer.lock", rb"\"packages\"", "low", "composer.lock (exact versions)"),
    ("/package.json", rb"\"(dependencies|scripts)\"", "low", "package.json"),
    ("/vendor/composer/installed.json", rb"\"(packages|name)\"", "low", "Installed PHP packages"),
    ("/vendor/autoload.php", rb"<\?php", "high", "PHP source served as text"),
    ("/docker-compose.yml", rb"services:", "medium", "Docker Compose file"),
    ("/compose.yaml", rb"services:", "medium", "Docker Compose file"),
    ("/Dockerfile", rb"(?m)^FROM\s", "low", "Dockerfile"),
    ("/config.php.bak", rb"(<\?php|DB_)", "critical", "Config backup"),
    ("/wp-config.php.bak", rb"DB_PASSWORD", "critical", "WordPress config backup"),
    ("/backup.sql", SQL, "critical", "Database dump"),
    ("/dump.sql", SQL, "critical", "Database dump"),
    ("/db.sql", SQL, "critical", "Database dump"),
    ("/database.sql", SQL, "critical", "Database dump"),
    ("/backup.zip", rb"^PK\x03\x04", "critical", "Site backup archive"),
    ("/site.zip", rb"^PK\x03\x04", "critical", "Site backup archive"),
    ("/www.zip", rb"^PK\x03\x04", "critical", "Site backup archive"),
    ("/backup.tar.gz", rb"^\x1f\x8b", "critical", "Site backup archive"),
    ("/phpinfo.php", rb"(phpinfo\(\)|PHP Version)", "medium", "phpinfo() page"),
    ("/info.php", rb"(phpinfo\(\)|PHP Version)", "medium", "phpinfo() page"),
    ("/server-status", rb"(Apache Server Status|Server uptime)", "medium", "Apache server-status"),
    ("/server-info", rb"Apache Server Information", "medium", "Apache server-info"),
    ("/nginx_status", rb"Active connections", "low", "nginx status page"),
    ("/error_log", rb"(PHP (Warning|Notice|Fatal)|\[error\])", "high", "Error log"),
    ("/debug.log", rb"(PHP (Warning|Notice|Fatal)|\[error\]|Stack trace)", "high", "Debug log"),
    ("/storage/logs/laravel.log", rb"(\.ERROR:|Stack trace)", "high", "Laravel log"),
]
# Private-looking text in an unknown path (used for the configurable extra paths).
SECRET_HINTS = re.compile(rb"(DB_PASS|DB_PASSWORD|MYSQL_ROOT|SECRET|PRIVATE KEY|<\?php|\[core\]|ref: refs/|\"require\"\s*:)", re.I)


async def check_sensitive_files(ctx) -> List[FindingObj]:
    extra = [(p, None, "high", "Private path") for p in (ctx.payloads.get("sensitive_paths") or [])]
    sem = asyncio.Semaphore(6)
    out: List[FindingObj] = []

    async def one(path, sig, sev, label):
        async with sem:
            p = await fetch(ctx.session, ctx.site_root + path, allow_redirects=False, max_bytes=65_536)
        if p.status != 200 or not p.body or _similar_to_soft404(p, ctx.soft404):
            return
        if sig is not None and re.search(sig, p.body[:65_536]):
            out.append(F(f"Exposed file: {label}", sev, p.url, f"{path} is publicly readable (signature matched, {p.size} bytes)"))
        elif sig is None and SECRET_HINTS.search(p.body):
            out.append(F(f"Exposed file: {label}", sev, p.url, f"{path} answers 200 with private-looking content"))
        elif not p.is_html:
            out.append(F(f"Exposed file: {label}", "medium", p.url,
                         f"{path} answers 200 ({p.h('content-type') or 'no content type'}, {p.size} bytes) — check what it contains",
                         confidence="potential"))

    await asyncio.gather(*(one(*row) for row in SENSITIVE + extra))
    return out


# ── HTTP methods ──────────────────────────────────────────────────────────────
async def check_http_methods(ctx) -> List[FindingObj]:
    out: List[FindingObj] = []
    opt = await fetch(ctx.session, ctx.base_url, method="OPTIONS", allow_redirects=False, max_bytes=4096)
    allow = (opt.h("allow") or opt.h("access-control-allow-methods")).upper()
    risky = [m for m in ("PUT", "DELETE", "PATCH", "TRACE", "CONNECT") if re.search(rf"\b{m}\b", allow)]
    if risky:
        out.append(F("HTTP methods advertised", "low", ctx.base_url, f"OPTIONS Allow: {allow} — {', '.join(risky)} should be off unless an API needs them",
                     confidence="potential"))
    tr = await fetch(ctx.session, ctx.base_url, method="TRACE", headers={"X-SecureScan-Trace": "probe-7731"},
                     allow_redirects=False, max_bytes=8192)
    if tr.status == 200 and b"probe-7731" in tr.body:
        out.append(F("TRACE method enabled", "medium", ctx.base_url, "TRACE echoes request headers back (cross-site tracing)"))
    return out


# ── Admin / debug endpoints ───────────────────────────────────────────────────
ADMIN_PATHS = ["/admin", "/admin/", "/admin/home", "/admin/login", "/administrator/", "/wp-admin/", "/wp-login.php",
               "/user/login", "/dashboard", "/cpanel"]
DB_TOOLS = ["/phpmyadmin/", "/pma/", "/adminer.php", "/adminer/"]
DEBUG_PATHS = ["/_debugbar", "/telescope", "/horizon", "/debug", "/_profiler", "/actuator", "/actuator/env",
               "/console", "/elmah.axd", "/trace.axd"]
DOC_PATHS = ["/api/docs", "/swagger-ui.html", "/swagger/index.html", "/graphql", "/graphiql"]


def _is_login(p: Probe) -> bool:
    low = p.text.lower()
    return 'type="password"' in low or "type='password'" in low or "login" in urlparse(p.url).path.lower()


async def check_access_control(ctx) -> List[FindingObj]:
    paths = ctx.payloads.get("admin_paths") or (ADMIN_PATHS + DB_TOOLS + DEBUG_PATHS + DOC_PATHS)
    sem = asyncio.Semaphore(6)
    out: List[FindingObj] = []
    login_pages = []

    async def one(path):
        async with sem:
            p = await fetch(ctx.session, ctx.site_root + path, max_bytes=65_536)
        if p.status != 200 or _similar_to_soft404(p, ctx.soft404) or not p.url.startswith(ctx.site_root):
            return
        if path in DEBUG_PATHS:
            out.append(F("Debug endpoint public", "high", p.url, f"{path} answers 200 to anyone ({p.size} bytes)", confidence="potential"))
        elif path in DB_TOOLS:
            out.append(F("Database tool public", "high" if not _is_login(p) else "medium", p.url,
                         f"{path} is reachable from the internet" + (" (login page)" if _is_login(p) else ""), confidence="potential"))
        elif path in DOC_PATHS:
            out.append(F("API documentation public", "low", p.url, f"{path} answers 200", confidence="info"))
        elif _is_login(p):
            login_pages.append(p.url)
        elif re.search(r"(logout|sign out|dashboard)", p.text, re.I):
            out.append(F("Admin area without login", "high", p.url, f"{path} shows an admin page without asking to log in",
                         confidence="potential"))

    await asyncio.gather(*(one(p) for p in paths))
    if login_pages:
        out.append(F("Admin login page public", "info", sorted(set(login_pages))[0],
                     f"Public admin login: {', '.join(sorted(set(login_pages))[:4])} — an IP allow-list or 2FA lowers brute-force risk",
                     confidence="info"))
    return out


# ── Known CVEs / components ───────────────────────────────────────────────────
JS_LIB = re.compile(r"(jquery|bootstrap|lodash|moment|angular|vue|react|swiper|select2)[-.@/]v?(\d+\.\d+\.\d+)", re.I)


async def check_cve(ctx) -> List[FindingObj]:
    home = ctx.home
    if not home or not home.status:
        return []
    comps = fingerprint.from_headers_and_body(ctx.base_url, home.headers, home.text)
    for name, ver in {(m.group(1).lower(), m.group(2)) for m in JS_LIB.finditer(home.text)}:
        comps.append({"ecosystem": "npm", "name": name, "version": ver, "source": ctx.host})
    out: List[FindingObj] = []
    if comps:
        listed = ", ".join(f"{c['name']} {c.get('version') or ''}".strip() for c in comps[:12])
        out.append(F("Software detected", "info", ctx.base_url, listed, confidence="info"))
    osv = [c for c in comps if c.get("ecosystem") in ("npm", "PyPI", "Packagist") and c.get("version")]
    if osv:
        loop = asyncio.get_running_loop()
        matches = await loop.run_in_executor(None, cve_checker.lookup_components, osv)
        for m in matches[:30]:
            n, comp = m["normalized"], m["component"]
            ids = ", ".join(n.get("cves") or [n.get("id") or "?"])
            out.append(F(f"Known vulnerability in {comp['name']} {comp['version']}", "medium", ctx.base_url,
                         f"{ids}: {(n.get('summary') or '')[:200]} (version read from file name / header — confirm the deployed version)",
                         confidence="potential", payload=n.get("id") or ""))
    return out


# ── Pages: CSRF, authentication forms, SSRF entry points, error leakage ──────
TOKEN_NAME = re.compile(r"(csrf|xsrf|token|nonce|authenticity)", re.I)
SSRF_PARAMS = {"url", "uri", "link", "src", "source", "dest", "destination", "callback", "feed", "host", "site",
               "proxy", "fetch", "image_url", "img", "webhook", "endpoint", "domain"}
LEAK = re.compile(
    r"(<b>(Warning|Notice|Deprecated|Fatal error|Parse error)</b>:|Stack trace:|Traceback \(most recent call last\)|"
    r"Uncaught (Exception|Error)|Whoops, looks like something went wrong|Illuminate\\|Symfony\\Component|"
    r"Server Error in '/' Application|SQLSTATE\[|PDOException|/var/www/[\w/.-]+\.php|[A-Z]:\\\\inetpub)", re.I)


def _forms(html: str, base: str):
    soup = BeautifulSoup(html, "html.parser")
    meta_token = bool(soup.find("meta", attrs={"name": TOKEN_NAME}))
    for f in soup.find_all("form"):
        inputs = f.find_all(["input", "textarea", "select"])
        yield {
            "method": (f.get("method") or "get").lower(),
            "action": urljoin(base, f.get("action") or base),
            "has_token": meta_token or any(TOKEN_NAME.search(i.get("name") or "") for i in inputs if i.get("type") == "hidden"),
            "has_password": any((i.get("type") or "").lower() == "password" for i in inputs),
            "names": [i.get("name") or "" for i in inputs],
        }


async def check_pages(ctx) -> List[FindingObj]:
    """CSRF / auth / SSRF / error leakage over the crawled HTML pages (no extra requests)."""
    out: List[FindingObj] = []
    seen_forms, seen_params = set(), set()
    want = ctx.checks
    for url, p in ctx.pages.items():
        if not p.is_html or p.status != 200:
            continue
        page_https = url.startswith("https://")
        for form in _forms(p.text, url):
            same_site = urlparse(form["action"]).netloc in ("", urlparse(url).netloc)
            key = (urlparse(form["action"]).path, form["method"])
            if "csrf" in want and form["method"] == "post" and same_site and not form["has_token"] and key not in seen_forms:
                seen_forms.add(key)
                out.append(F("POST form without CSRF token", "medium", url, f"form → {form['action']} has no token field "
                             "(SameSite cookies reduce but don't remove the risk)", confidence="potential"))
            if "auth" in want and form["has_password"]:
                if not page_https:
                    out.append(F("Login form over plain HTTP", "high", url, "password is sent unencrypted"))
                elif form["action"].startswith("http://"):
                    out.append(F("Login form posts to HTTP", "high", url, f"form action {form['action']}"))
                if form["method"] == "get":
                    out.append(F("Password sent in URL", "medium", url, "password form uses GET (ends up in logs and history)"))
            if "ssrf" in want:
                for n in form["names"]:
                    if n.lower() in SSRF_PARAMS and (form["action"], n) not in seen_params:
                        seen_params.add((form["action"], n))
                        out.append(F("SSRF entry point", "low", url, f"form field '{n}' may take a URL the server fetches — verify manually",
                                     confidence="potential", payload=n))
        if "ssrf" in want:
            for k, v in parse_qsl(urlparse(url).query, keep_blank_values=True):
                if (k.lower() in SSRF_PARAMS or re.match(r"^(https?:)?//", v)) and (urlparse(url).path, k) not in seen_params:
                    seen_params.add((urlparse(url).path, k))
                    out.append(F("SSRF entry point", "low", url, f"parameter '{k}' carries a URL — verify the server does not fetch it",
                                 confidence="potential", payload=k))
        if "disclosure" in want:
            m = LEAK.search(p.text) or next((re.search(re.escape(e), p.text, re.I) for e in DB_ERRORS if e.lower() in p.text.lower()), None)
            if m:
                out.append(F("Error message leaked", "medium", url, f"page shows internal error text: “{m.group(0)[:120]}”"))
    if "disclosure" in want and ctx.soft404 and ctx.soft404.status >= 400 and LEAK.search(ctx.soft404.text):
        out.append(F("Error page leaks internals", "medium", ctx.soft404.url, "the 404 / error page shows stack trace or file paths"))
    return out


# ── TLS ──────────────────────────────────────────────────────────────────────
def _cert_info(host: str, port: int) -> dict:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=10) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
            return {"ok": True, "cert": ss.getpeercert(), "version": ss.version(), "cipher": ss.cipher()}
    except ssl.SSLCertVerificationError as e:
        return {"ok": False, "error": e.verify_message or str(e), "code": e.verify_code}
    except OSError as e:
        return {"ok": False, "error": f"{e.__class__.__name__}: {e}", "network": True}


def _name(rdn) -> str:
    d = {k: v for part in rdn for k, v in part}
    return d.get("organizationName") or d.get("commonName") or "?"


async def check_tls_cert(ctx) -> List[FindingObj]:
    if not ctx.https_port:
        return []
    info = await asyncio.get_running_loop().run_in_executor(None, _cert_info, ctx.host, ctx.https_port)
    url = f"https://{ctx.host}"
    if not info["ok"]:
        if info.get("network"):
            return [F("HTTPS not reachable", "high", url, info["error"])]
        code = info.get("code")
        sev = "critical" if code == 10 else "high"
        what = {10: "expired", 62: "does not match the host name", 18: "is self-signed", 19: "is self-signed (chain)"}.get(code, "failed verification")
        return [F("TLS certificate invalid", sev, url, f"certificate {what}: {info['error']}")]
    cert = info["cert"]
    end = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days = (end - datetime.now(timezone.utc)).days
    issuer = _name(cert.get("issuer", ()))
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    sev = "high" if days <= 7 else "medium" if days <= 21 else "info"
    out = [F("TLS certificate", sev, url, f"valid until {end:%Y-%m-%d} ({days} days), issuer {issuer}, names: {', '.join(sans[:5])}",
             confidence="confirmed" if sev != "info" else "info")]
    return out


_VERSIONS = [("TLS 1.0", "TLSv1"), ("TLS 1.1", "TLSv1_1"), ("TLS 1.2", "TLSv1_2"), ("TLS 1.3", "TLSv1_3")]


def _try_tls(host: str, port: int, version: Optional[str] = None, ciphers: Optional[str] = None) -> Tuple[str, str]:
    """('yes'|'no'|'untestable', detail)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        if version:
            v = getattr(ssl.TLSVersion, version)
            ctx.minimum_version = ctx.maximum_version = v
            if version in ("TLSv1", "TLSv1_1"):
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        if ciphers:
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_ciphers(ciphers)
    except (ValueError, ssl.SSLError) as e:
        return "untestable", str(e)
    try:
        with socket.create_connection((host, port), timeout=8) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
            return "yes", f"{ss.version()} {ss.cipher()[0]}"
    except ssl.SSLError as e:
        msg = str(e).upper()
        if "NO_PROTOCOLS_AVAILABLE" in msg or "NO_CIPHERS_AVAILABLE" in msg:  # this machine can't offer it
            return "untestable", str(e)
        return "no", str(e)
    except OSError as e:
        return "no", str(e)


async def check_tls_config(ctx) -> List[FindingObj]:
    if not ctx.https_port:
        return []
    loop = asyncio.get_running_loop()
    res = {}
    for label, ver in _VERSIONS:
        res[label] = await loop.run_in_executor(None, _try_tls, ctx.host, ctx.https_port, ver, None)
    url = f"https://{ctx.host}"
    yes = [k for k, v in res.items() if v[0] == "yes"]
    untestable = [k for k, v in res.items() if v[0] == "untestable"]
    out = [F("TLS protocols", "info", url, f"accepted: {', '.join(yes) or 'none'}"
             + (f"; not testable from this machine: {', '.join(untestable)}" if untestable else ""), confidence="info")]
    old = [k for k in ("TLS 1.0", "TLS 1.1") if res[k][0] == "yes"]
    if old:
        out.append(F("Outdated TLS versions accepted", "medium", url, f"{', '.join(old)} still accepted — allow TLS 1.2+ only"))
    if res["TLS 1.3"][0] == "no":
        out.append(F("TLS 1.3 not supported", "low", url, "enable TLS 1.3 for faster, safer handshakes"))
    weak = await loop.run_in_executor(None, _try_tls, ctx.host, ctx.https_port, None, "RC4:3DES:DES:NULL:EXPORT:aNULL:@SECLEVEL=0")
    if weak[0] == "yes":
        out.append(F("Weak TLS cipher accepted", "high", url, weak[1]))
    return out


# ── HTTPS enforcement + HSTS quality ─────────────────────────────────────────
async def check_https_redirect(ctx) -> List[FindingObj]:
    out: List[FindingObj] = []
    if ctx.scheme != "https":
        p = await fetch(ctx.session, f"https://{ctx.host}/", max_bytes=1024, timeout=10)
        if p.status:
            out.append(F("Site not served over HTTPS", "high", ctx.base_url, "HTTPS works but the target uses http:// — redirect everything to https://"))
        else:
            out.append(F("No HTTPS", "high", ctx.base_url, "the site has no working HTTPS"))
        return out
    p = await fetch(ctx.session, f"http://{ctx.host}/", allow_redirects=False, max_bytes=1024, timeout=10)
    loc = p.h("location")
    if p.status in (301, 308) and loc.startswith("https://"):
        pass
    elif p.status in (302, 303, 307) and loc.startswith("https://"):
        out.append(F("Temporary HTTP→HTTPS redirect", "low", f"http://{ctx.host}/", f"{p.status} → {loc[:80]}; use 301 or 308"))
    elif p.status:
        out.append(F("HTTP not redirected to HTTPS", "medium", f"http://{ctx.host}/", f"http:// answers {p.status} (location: {loc or 'none'})"))
    hsts = (ctx.home.h("strict-transport-security") if ctx.home else "").lower()
    if hsts:  # missing HSTS is reported by the Security headers check
        m = re.search(r"max-age=(\d+)", hsts)
        age = int(m.group(1)) if m else 0
        if age < 15_552_000:
            out.append(F("Short HSTS max-age", "low", ctx.base_url, f"max-age={age}s — use at least 15552000 (180 days)"))
        if "includesubdomains" not in hsts:
            out.append(F("HSTS without includeSubDomains", "info", ctx.base_url, hsts, confidence="info"))
    return out


# ── DNS (DNS-over-HTTPS lookups of the target's public records) ──────────────
DOH = "https://cloudflare-dns.com/dns-query"


def _apex(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("com", "net", "org", "gov", "edu", "ac", "co"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


async def _dns(ctx, name: str, rtype: str) -> List[str]:
    p = await fetch(ctx.session, f"{DOH}?name={name}&type={rtype}", headers={"accept": "application/dns-json"}, timeout=10)
    try:
        import json
        return [a.get("data", "") for a in json.loads(p.text).get("Answer", []) if a.get("type") != 5 or rtype == "CNAME"]
    except Exception:
        return []


async def check_dns(ctx) -> List[FindingObj]:
    if is_ip(ctx.host) or ctx.host in ("localhost",) or "." not in ctx.host:
        return [F("DNS", "info", ctx.base_url, "target is an IP / local name — DNS checks skipped", confidence="info")]
    apex = _apex(ctx.host)
    names = [(ctx.host, "A"), (ctx.host, "AAAA"), (ctx.host, "CNAME"), (apex, "NS"), (apex, "MX"), (apex, "TXT"),
             (apex, "CAA"), (f"_dmarc.{apex}", "TXT")]
    res = await asyncio.gather(*(_dns(ctx, n, t) for n, t in names))
    r = {f"{n}/{t}": v for (n, t), v in zip(names, res)}
    a, aaaa, mx, txt = r[f"{ctx.host}/A"], r[f"{ctx.host}/AAAA"], r[f"{apex}/MX"], r[f"{apex}/TXT"]
    out = [F("DNS records", "info", ctx.base_url,
             f"A: {', '.join(a) or '—'} · AAAA: {', '.join(aaaa) or '—'} · NS: {', '.join(r[f'{apex}/NS'][:3]) or '—'} · MX: {', '.join(mx[:3]) or '—'}",
             confidence="info")]
    spf = [t for t in txt if "v=spf1" in t.lower()]
    dmarc = [t for t in r[f"_dmarc.{apex}/TXT"] if "v=dmarc1" in t.lower()]
    if not spf:
        out.append(F("No SPF record", "low" if mx else "info", ctx.base_url, f"{apex} has no SPF TXT record — anyone can send mail as @{apex}",
                     confidence="confirmed" if mx else "info"))
    if not dmarc:
        out.append(F("No DMARC record", "low" if mx else "info", ctx.base_url, f"_dmarc.{apex} has no DMARC policy",
                     confidence="confirmed" if mx else "info"))
    if not r[f"{apex}/CAA"]:
        out.append(F("No CAA record", "info", ctx.base_url, "a CAA record limits which CAs may issue certificates", confidence="info"))
    return out


# ── Version disclosure ───────────────────────────────────────────────────────
async def check_version(ctx) -> List[FindingObj]:
    if not ctx.home:
        return []
    h = ctx.home.headers
    leaks = [f"{k}: {h[k]}" for k in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")
             if k in h and re.search(r"\d", h[k])]
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']*\d[^"\']*)', ctx.home.text, re.I)
    if gen:
        leaks.append(f"meta generator: {gen.group(1)}")
    return [F("Version disclosure", "low", ctx.base_url, "; ".join(leaks) + " — hide versions (server_tokens off, expose_php = Off)")] if leaks else []


# ── robots.txt / sitemap.xml ─────────────────────────────────────────────────
async def check_robots_sitemap(ctx) -> List[FindingObj]:
    out: List[FindingObj] = []
    rb = await fetch(ctx.session, ctx.site_root + "/robots.txt", max_bytes=65_536)
    if rb.status == 200 and not rb.is_html:
        dis = re.findall(r"(?im)^\s*disallow:\s*(\S+)", rb.text)
        hints = [d for d in dis if re.search(r"(admin|backup|private|secret|config|db|sql|internal|staging|dev|test|old)", d, re.I)]
        out.append(F("robots.txt", "info", rb.url, f"{len(dis)} Disallow rules" + (f"; reveals: {', '.join(hints[:6])}" if hints else ""),
                     confidence="info"))
        if hints:
            out.append(F("robots.txt reveals private paths", "low", rb.url, f"listed for everyone to read: {', '.join(hints[:6])}",
                         confidence="potential"))
    else:
        out.append(F("No robots.txt", "info", ctx.site_root + "/robots.txt", f"status {rb.status or rb.error}", confidence="info"))
    sm = ctx.sitemap
    if sm and sm.status == 200 and not sm.is_html:
        locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", sm.text)
        bad = [u for u in locs if urlparse(u).netloc and urlparse(u).netloc != ctx.netloc]
        insecure = [u for u in locs if ctx.scheme == "https" and u.startswith("http://")]
        out.append(F("sitemap.xml", "info", sm.url, f"{len(locs)} URLs listed", confidence="info"))
        if bad:
            out.append(F("Sitemap lists another host", "low", sm.url, f"e.g. {bad[0]} — the site URL setting may be wrong"))
        if insecure:
            out.append(F("Sitemap lists http:// URLs", "low", sm.url, f"{len(insecure)} URLs use http:// on an https site (e.g. {insecure[0]})"))
    else:
        out.append(F("No sitemap.xml", "low", ctx.site_root + "/sitemap.xml", f"status {sm.status if sm else '—'} — search engines index slower",
                     confidence="info"))
    return out


# ── CDN / firewall ───────────────────────────────────────────────────────────
CDN_SIGNS = [("Cloudflare", ("cf-ray",), "cloudflare"), ("Amazon CloudFront", ("x-amz-cf-id",), "cloudfront"),
             ("Fastly", ("x-served-by", "x-fastly-request-id"), "fastly"), ("Akamai", ("x-akamai-transformed",), "akamai"),
             ("Vercel", ("x-vercel-id",), "vercel"), ("Netlify", ("x-nf-request-id",), "netlify")]


async def check_cdn(ctx) -> List[FindingObj]:
    if not ctx.home:
        return []
    h = ctx.home.headers
    cdn = next((name for name, keys, srv in CDN_SIGNS if any(k in h for k in keys) or srv in h.get("server", "").lower()), "")
    out = [F("CDN", "info", ctx.base_url, f"served through {cdn}" + (f", HTML cache: {h.get('cf-cache-status')}" if h.get("cf-cache-status") else "")
             if cdn else "no CDN detected — the origin server answers directly", confidence="info")]
    waf = await fetch(ctx.session, ctx.base_url + ("&" if "?" in ctx.base_url else "?") + "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E&file=..%2F..%2F..%2Fetc%2Fpasswd",
                      max_bytes=4096, timeout=15)
    if waf.status in (403, 406, 429) or waf.h("cf-mitigated"):
        out.append(F("Firewall blocks attack patterns", "info", waf.url, f"an obvious attack request got {waf.status}" + (f" ({cdn})" if cdn else ""),
                     confidence="info"))
    elif waf.status:
        out.append(F("No firewall blocking observed", "low", waf.url, f"an obvious XSS / path-traversal request got {waf.status} — a WAF (e.g. Cloudflare managed rules) would block it",
                     confidence="potential"))
    return out


# ── Misconfiguration ─────────────────────────────────────────────────────────
DEFAULT_PAGES = re.compile(r"(Welcome to nginx!|Apache2 (Ubuntu|Debian) Default Page|It works!</h1>|IIS Windows Server|Test Page for the Apache)", re.I)


async def check_misconfig(ctx) -> List[FindingObj]:
    out: List[FindingObj] = []
    if ctx.home and DEFAULT_PAGES.search(ctx.home.text):
        out.append(F("Default server page", "medium", ctx.base_url, "the web server's default page is shown"))
    if ctx.home:
        dbg = [k for k in ("x-debug-token", "x-debug-token-link", "x-symfony-profiler", "x-debug") if k in ctx.home.headers]
        if dbg:
            out.append(F("Debug mode headers", "medium", ctx.base_url, ", ".join(dbg)))
    if ctx.soft404 and ctx.soft404.status == 200:
        out.append(F("Unknown pages return 200", "low", ctx.soft404.url,
                     ("a URL that doesn't exist redirects to a page that answers 200" if ctx.soft404.redirected
                      else "a page that doesn't exist answers 200") + " instead of 404 (soft 404 — search engines index junk URLs)"))
    errors = [u for u, p in ctx.pages.items() if p.status >= 500]
    if errors:
        out.append(F("Server errors (5xx)", "medium", errors[0], f"{len(errors)} page(s) answered 5xx, e.g. {', '.join(errors[:3])}"))
    if ctx.scheme == "https":
        mixed = set()
        for u, p in ctx.pages.items():
            if p.is_html:
                for m in re.finditer(r'<(?:script|link|img|iframe|source)[^>]+(?:src|href)=["\'](http://[^"\']+)', p.text, re.I):
                    mixed.add(m.group(1))
        if mixed:
            out.append(F("Mixed content", "medium", ctx.base_url, f"{len(mixed)} http:// resources on https pages, e.g. {sorted(mixed)[0][:100]}"))
    return out
