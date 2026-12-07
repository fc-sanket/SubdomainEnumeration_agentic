"""autocontext.py — the agent gathers its own context about a target (so the tester never has
to type any). Fetches the homepage and pulls brand / products / tech signals the LLM curator
can use to generate target-specific subdomain words.

Never raises; returns "" on any failure (the curator then runs on found-subs alone).
"""
import re
import sys
from urllib.parse import urljoin, urlparse

_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
       "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")

_REDIRECT_CODES = (301, 302, 303, 307, 308)

def _in_scope(url, root):
    """True only if url's host is the target root or a subdomain of it. SSRF guard: we never
    follow a redirect off-target (e.g. homepage -> 169.254.169.254 or an internal host)."""
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return False
    return bool(host) and (host == root or host.endswith("." + root))

def _get(url, root, timeout=8, max_redirects=4):
    """Return (html, headers_dict) or (None, {}). Follows redirects ONLY to hosts within
    `root` (so apex->www / http->https still work, but an off-target redirect stops here).
    Tries requests, falls back to a non-following urllib."""
    try:
        import requests
        seen = 0
        cur = url
        while seen <= max_redirects:
            r = requests.get(cur, headers={"User-Agent": _UA}, timeout=timeout,
                             verify=False, allow_redirects=False)
            if r.status_code in _REDIRECT_CODES and r.headers.get("location"):
                nxt = urljoin(cur, r.headers["location"])
                if not _in_scope(nxt, root):
                    break
                cur = nxt
                seen += 1
                continue
            return (r.text or "")[:200000], {k.lower(): v for k, v in r.headers.items()}
    except Exception:
        pass
    try:
        import ssl
        import urllib.request

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        opener = urllib.request.build_opener(_NoRedirect,
                                             urllib.request.HTTPSHandler(context=ctx))
        req = urllib.request.Request(url, headers={"User-Agent": _UA})
        with opener.open(req, timeout=timeout) as resp:
            if not _in_scope(resp.geturl(), root):
                return None, {}
            html = resp.read(200000).decode("utf-8", "ignore")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return html, hdrs
    except Exception:
        return None, {}

def _first(pattern, text, flags=re.I | re.S):
    m = re.search(pattern, text, flags)
    return (m.group(1).strip() if m else "")[:300]

def fetch_context(root, max_chars=1500):
    """Fetch the target homepage and extract a compact context string:
    title, meta description/keywords, generator/tech, and server tech headers."""
    html, hdrs = (None, {})
    for scheme in ("https", "http"):
        html, hdrs = _get(f"{scheme}://{root}", root)
        if html is not None:
            break
    if html is None:
        print(f"[autocontext] could not fetch {root} — no context", file=sys.stderr)
        return ""

    bits = []
    title = _first(r"<title[^>]*>(.*?)</title>", html)
    if title:
        bits.append(f"title: {re.sub(r'\s+', ' ', title)}")
    desc = _first(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']+)', html)
    if desc:
        bits.append(f"description: {desc}")
    keys = _first(r'<meta[^>]+name=["\']keywords["\'][^>]+content=["\']([^"\']+)', html)
    if keys:
        bits.append(f"keywords: {keys}")
    gen = _first(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', html)
    if gen:
        bits.append(f"generator: {gen}")
    tech = []
    for h in ("server", "x-powered-by", "x-generator", "via"):
        if hdrs.get(h):
            tech.append(f"{h}={hdrs[h]}")
    if tech:
        bits.append("tech: " + ", ".join(tech))
    site = _first(r'<meta[^>]+property=["\']og:site_name["\'][^>]+content=["\']([^"\']+)', html)
    if site:
        bits.append(f"site: {site}")

    out = " | ".join(bits)[:max_chars]
    if out:
        print(f"[autocontext] gathered {len(out)} chars of context for {root}", file=sys.stderr)
    return out
