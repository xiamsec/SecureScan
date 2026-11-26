# scanner/catalog.py
# The 4 testing categories shown on the Test Configuration screen.
# One source of truth: GET /api/scans/catalog serves it to the UI, and
# scanner/suite.py runs the check ids of the selected categories.
#
# A check id listed in two categories (e.g. "headers") runs ONCE per scan;
# its findings are filed under the first selected category that lists it.
from __future__ import annotations

from typing import Dict, List

CATEGORIES: List[dict] = [
    {
        "id": "security",
        "title": "Security & Vulnerability Testing",
        "description": "Injection, XSS, CSRF, CORS, sessions, access control, exposed files and known CVEs — OWASP Top 10 coverage.",
        "checks": [
            {"id": "sqli", "name": "SQL injection", "owasp": "A03"},
            {"id": "xss", "name": "Cross-site scripting (XSS)", "owasp": "A03"},
            {"id": "nosqli", "name": "NoSQL injection", "owasp": "A03"},
            {"id": "lfi", "name": "File inclusion (LFI/RFI)", "owasp": "A03"},
            {"id": "ssti", "name": "Server-side template injection", "owasp": "A03"},
            {"id": "cmdi", "name": "Command injection", "owasp": "A03"},
            {"id": "ssrf", "name": "SSRF entry points", "owasp": "A10"},
            {"id": "open_redirect", "name": "Open redirect", "owasp": "A01"},
            {"id": "csrf", "name": "CSRF protection on forms", "owasp": "A01"},
            {"id": "cors", "name": "CORS policy", "owasp": "A05"},
            {"id": "auth", "name": "Authentication weaknesses", "owasp": "A07"},
            {"id": "session", "name": "Session & cookie security", "owasp": "A07"},
            {"id": "headers", "name": "HTTP security headers", "owasp": "A05"},
            {"id": "http_methods", "name": "HTTP methods (OPTIONS / TRACE)", "owasp": "A05"},
            {"id": "exposure", "name": "Directory listing & sensitive files", "owasp": "A05"},
            {"id": "disclosure", "name": "Information disclosure & error leakage", "owasp": "A05"},
            {"id": "cve", "name": "Known CVEs & software versions", "owasp": "A06"},
            {"id": "access_control", "name": "Access control: admin & debug endpoints", "owasp": "A01"},
        ],
    },
    {
        "id": "performance",
        "title": "Performance & Optimization Testing",
        "description": "TTFB, response-time percentiles, Core Web Vitals, page weight, compression, caching and bottlenecks.",
        "checks": [
            {"id": "ttfb", "name": "Time to First Byte per page"},
            {"id": "response_times", "name": "Response time (avg, median, p95)"},
            {"id": "web_vitals", "name": "Core Web Vitals (LCP, CLS, INP proxy)"},
            {"id": "page_weight", "name": "Page weight & request count"},
            {"id": "compression", "name": "Compression (gzip / brotli)"},
            {"id": "caching", "name": "Browser caching of static files"},
            {"id": "images", "name": "Image optimization"},
            {"id": "minify", "name": "CSS / JavaScript minification"},
            {"id": "backend_time", "name": "Server & database time indicators"},
            {"id": "slow_endpoints", "name": "Slow endpoints & bottlenecks"},
            {"id": "http_protocol", "name": "HTTP/2, keep-alive & CDN delivery"},
            {"id": "perf_recommendations", "name": "Performance recommendations"},
        ],
    },
    {
        "id": "load",
        "title": "Load & Stress Testing",
        "description": "Simulated concurrent visitors with ramp-up, spike and sustained load; RPS, p50/p95/p99, errors and safe capacity. Needs a separate confirmation.",
        "checks": [
            {"id": "load_concurrency", "name": "Concurrent visitor simulation"},
            {"id": "load_ramp", "name": "Gradual ramp-up with configurable limits"},
            {"id": "load_rps", "name": "Requests per second (RPS)"},
            {"id": "load_latency", "name": "Response time under load (p50, p95, p99)"},
            {"id": "load_errors", "name": "Error rate, timeouts & HTTP 5xx"},
            {"id": "load_capacity", "name": "Capacity estimate & breaking point"},
            {"id": "load_spike", "name": "Spike test"},
            {"id": "load_soak", "name": "Sustained (soak) test"},
            {"id": "load_resources", "name": "Server resources (optional agent)"},
            {"id": "load_safety", "name": "Auto-stop thresholds & emergency stop"},
        ],
    },
    {
        "id": "infra",
        "title": "Infrastructure, SSL & Configuration Auditing",
        "description": "Certificates, HTTPS enforcement, TLS setup, DNS, headers, version disclosure, exposed files, admin endpoints and CDN.",
        "checks": [
            {"id": "tls_cert", "name": "SSL/TLS certificate validity & expiry"},
            {"id": "https_redirect", "name": "HTTPS enforcement, redirects & HSTS"},
            {"id": "tls_config", "name": "TLS protocols & ciphers"},
            {"id": "dns", "name": "DNS records & mail-domain setup"},
            {"id": "headers", "name": "HTTP security headers", "owasp": "A05"},
            {"id": "session", "name": "Cookie flags", "owasp": "A07"},
            {"id": "version", "name": "Web server & PHP version disclosure"},
            {"id": "exposure", "name": "Exposed config & backup files", "owasp": "A05"},
            {"id": "access_control", "name": "Public admin & debug endpoints", "owasp": "A01"},
            {"id": "robots_sitemap", "name": "robots.txt & sitemap.xml"},
            {"id": "cdn", "name": "CDN / firewall indicators (Cloudflare)"},
            {"id": "misconfig", "name": "Server misconfiguration & mixed content"},
            {"id": "infra_recommendations", "name": "Configuration recommendations"},
        ],
    },
]

CATEGORY_IDS = [c["id"] for c in CATEGORIES]
OWASP = {
    "A01": "A01:2021 Broken Access Control", "A02": "A02:2021 Cryptographic Failures",
    "A03": "A03:2021 Injection", "A05": "A05:2021 Security Misconfiguration",
    "A06": "A06:2021 Vulnerable & Outdated Components", "A07": "A07:2021 Identification & Authentication Failures",
    "A10": "A10:2021 Server-Side Request Forgery",
}

# Load-test limits: the UI defaults (safe for a small server) — the hard caps live in config.settings.
LOAD_DEFAULTS = {
    "profile": "ramp",          # ramp | spike | soak
    "steps": [1, 5, 10, 20, 30],
    "step_seconds": 30,
    "think_seconds": 0.5,       # pause between one visitor's clicks
    "max_rps": 0,               # 0 = no cap (visitors × think time decide)
    "max_requests": 200_000,
    "spike_users": 50, "spike_seconds": 20,
    "soak_users": 10, "soak_minutes": 10,
    "stop_error_pct": 5.0,      # stop when errors exceed this (5-s window)…
    "stop_p95_ms": 5000,        # …or p95 exceeds this
    "timeout_seconds": 30,
    "host_header": "",          # LAN test: real domain as Host, URL = server IP
    "agent_url": "",            # optional server-metrics agent (JSON)
}


def selected_checks(categories: List[str]) -> Dict[str, dict]:
    """check id → {category, name, owasp} for the selected categories; first category wins a shared check."""
    out: Dict[str, dict] = {}
    for cat in CATEGORIES:
        if cat["id"] not in categories:
            continue
        for chk in cat["checks"]:
            out.setdefault(chk["id"], {"category": cat["id"], "name": chk["name"], "owasp": chk.get("owasp", "")})
    return out


def public_catalog() -> List[dict]:
    return [
        {**{k: v for k, v in c.items() if k != "checks"}, "checks": c["checks"], "check_count": len(c["checks"])}
        for c in CATEGORIES
    ]
