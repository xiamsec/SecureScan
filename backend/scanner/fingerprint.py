# scanner/fingerprint.py
# Lightweight fingerprint helpers to extract component hints from HTTP response.
# Returns list of component dicts like {"ecosystem":"PyPI"/"npm"/"generic","name": "...", "version": "..."}

import re
from typing import List, Dict
from urllib.parse import urlparse

def from_headers_and_body(url: str, headers: dict, body_text: str) -> List[Dict]:
    """
    Basic heuristics:
    - WordPress: look for 'wp-content' or meta generator
    - Joomla/Drupal: look for meta generator
    - Node/Express: header 'x-powered-by: Express'
    - Django: often 'csrftoken' cookie or 'X-Frame-Options: SAMEORIGIN' doesn't identify version.
    Returns components list (may be incomplete).
    """
    out = []
    host = urlparse(url).hostname or url
    # WordPress
    if "wp-content" in body_text or re.search(r"WordPress", body_text, re.I):
        # try meta generator
        m = re.search(r'<meta name="generator" content="WordPress\s*([\d\.]+)"', body_text, re.I)
        version = m.group(1) if m else ""
        out.append({"ecosystem": "WordPress", "name": "WordPress", "version": version, "source": host})
    # Joomla
    if re.search(r"Joomla!", body_text, re.I) or "content=\"Joomla" in body_text:
        m = re.search(r'<meta name="generator" content="Joomla\!? ?([\d\.]+)?"', body_text, re.I)
        out.append({"ecosystem": "Joomla", "name": "Joomla", "version": (m.group(1) if m else ""), "source": host})
    # Drupal
    if re.search(r"Drupal", body_text, re.I):
        out.append({"ecosystem": "Drupal", "name": "Drupal", "version": "", "source": host})
    # Generic node indicator
    xpb = headers.get("X-Powered-By", "") or headers.get("x-powered-by", "")
    if "Express" in xpb or "node" in xpb.lower():
        out.append({"ecosystem": "npm", "name": xpb.strip(), "version": "", "source": host})
    # Server header might indicate versions e.g., Apache/2.4.41 (Ubuntu)
    serv = headers.get("Server") or headers.get("server") or ""
    if serv:
        # break into name/version if present
        m = re.match(r"([^/]+)/([\d\.]+)", serv)
        if m:
            out.append({"ecosystem": "server", "name": m.group(1), "version": m.group(2), "source": host})
        else:
            out.append({"ecosystem": "server", "name": serv, "version": "", "source": host})
    # Generic package detection from HTML comments or scripts
    # Example: detect jQuery version from /jquery-3.5.1.min.js references
    jq = re.search(r"jquery(?:-|\.)([\d\.]+)\.min\.js", body_text, re.I)
    if jq:
        out.append({"ecosystem": "npm", "name": "jquery", "version": jq.group(1), "source": host})

    # dedupe by (ecosystem,name,version)
    uniq = []
    seen = set()
    for c in out:
        key = (c.get("ecosystem"), c.get("name"), c.get("version"))
        if key in seen:
            continue
        seen.add(key)
        uniq.append(c)
    return uniq
