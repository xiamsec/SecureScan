# scanner/cve_checker.py
# Simple OSV-backed CVE/ vuln lookup for packages/components.
# Uses OSV API (https://osv.dev) to query package+version vulnerabilities.
# Caches results in a local JSON file to reduce network calls.

import json
import os
import time
from typing import List, Dict, Optional
import requests

OSV_URL = "https://api.osv.dev/v1/query"
CACHE_PATH = os.path.join(os.path.dirname(__file__), ".osv_cache.json")
CACHE_TTL = 60 * 60 * 24  # 1 day

def _load_cache() -> Dict:
    try:
        with open(CACHE_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}

def _save_cache(cache: Dict):
    try:
        with open(CACHE_PATH, "w", encoding="utf-8") as f:
            json.dump(cache, f)
    except Exception:
        pass

def query_osv_for_package(ecosystem: str, name: str, version: str) -> List[Dict]:
    """
    Query OSV for a package name+version.
    ecosystem example: "PyPI", "npm", "Maven"
    Returns list of vulnerabilities (raw OSV entries) or empty list.
    """
    cache = _load_cache()
    key = f"{ecosystem}::{name}::{version}"
    entry = cache.get(key)
    now = int(time.time())
    if entry and (now - entry.get("_ts", 0) < CACHE_TTL):
        return entry.get("vulns", [])

    body = {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
    try:
        r = requests.post(OSV_URL, json=body, timeout=10)
        r.raise_for_status()
    except Exception as exc:
        # network error -> return empty but don't crash scanner
        return []

    data = r.json() or {}
    vulns = data.get("vulns") or data.get("vulnerabilities") or []
    cache[key] = {"_ts": now, "vulns": vulns}
    _save_cache(cache)
    return vulns

def normalize_osv_entry(osv_entry: Dict) -> Dict:
    """
    Convert an OSV entry to a compact standardized dict we can show in report.
    """
    out = {}
    out["id"] = osv_entry.get("id")
    out["summary"] = osv_entry.get("summary") or ""
    out["details"] = osv_entry.get("details") or ""
    out["references"] = [r.get("url") for r in (osv_entry.get("references") or []) if r.get("url")]
    # severity may be under "severity" or in "database_specific" or "metrics"
    sev = ""
    if "severity" in osv_entry and osv_entry["severity"]:
        sev = ",".join([s.get("type", "") + ":" + s.get("score", "") for s in osv_entry["severity"]])
    out["severity"] = sev or ""
    # gather CVE ids from aliases/references
    aliases = osv_entry.get("aliases") or []
    cves = [a for a in aliases if a.startswith("CVE-")]
    out["cves"] = cves
    return out

def lookup_components(components: List[Dict]) -> List[Dict]:
    """
    components: list of dicts like {"ecosystem": "PyPI","name":"requests","version":"2.25.1"}
    Returns list of normalized vuln matches.
    """
    results = []
    for comp in components:
        eco = comp.get("ecosystem")
        name = comp.get("name")
        ver = comp.get("version")
        if not (eco and name and ver):
            continue
        vulns = query_osv_for_package(eco, name, ver)
        for v in vulns:
            results.append({
                "component": {"ecosystem": eco, "name": name, "version": ver},
                "osv_raw": v,
                "normalized": normalize_osv_entry(v)
            })
    return results
