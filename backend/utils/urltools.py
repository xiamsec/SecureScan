from urllib.parse import urljoin, urlparse, urlunparse, urlencode, parse_qsl

def normalize_url(base: str, href: str) -> str | None:
    if not href:
        return None
    u = urljoin(base, href)
    parsed = urlparse(u)
    if parsed.scheme not in ("http", "https"):
        return None
    # Strip fragments
    parsed = parsed._replace(fragment="")
    return urlunparse(parsed)

def same_origin(a: str, b: str) -> bool:
    pa, pb = urlparse(a), urlparse(b)
    return (pa.scheme, pa.netloc) == (pb.scheme, pb.netloc)

def set_query_param(url: str, key: str, value: str) -> str:
    p = urlparse(url)
    qs = dict(parse_qsl(p.query, keep_blank_values=True))
    qs[key] = value
    new_q = urlencode(qs, doseq=True)
    return urlunparse(p._replace(query=new_q))