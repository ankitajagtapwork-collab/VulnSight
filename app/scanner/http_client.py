"""A deliberately restricted HTTP client. Every redirect hop is re-validated."""
from urllib.parse import urljoin, urlparse

import requests
import urllib3

from .safety import normalise_url, resolve_public

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
USER_AGENT = "SecureScanAI/1.0 (authorised passive assessment)"


def safe_get(url, timeout=8, max_redirects=5, max_bytes=65536, read_body=False, verify=True):
    """GET a URL following redirects manually (max_redirects) and re-checking
    each hop against the SSRF rules. Never reads more than max_bytes of body."""
    chain, cookies, total = [], [], 0.0
    current = url
    for _ in range(max_redirects + 1):
        normalise_url(current)
        resolve_public(urlparse(current).hostname)
        resp = requests.get(current, timeout=timeout, allow_redirects=False, stream=True,
                            verify=verify, headers={"User-Agent": USER_AGENT})
        try:
            total += resp.elapsed.total_seconds()
            chain.append({"url": current, "status": resp.status_code})
            raw = resp.raw.headers
            cookies.extend(raw.getlist("Set-Cookie") if hasattr(raw, "getlist") else [])
            location = resp.headers.get("Location")
            if resp.is_redirect and location:
                current = urljoin(current, location)
                continue
            body = b""
            if read_body:
                for chunk in resp.iter_content(4096):
                    body += chunk
                    if len(body) >= max_bytes:
                        body = body[:max_bytes]
                        break
            return {"final_url": current, "status_code": resp.status_code,
                    "headers": dict(resp.headers), "set_cookies": cookies,
                    "chain": chain, "elapsed": total, "body": body}
        finally:
            resp.close()
    raise requests.exceptions.TooManyRedirects(f"More than {max_redirects} redirects.")