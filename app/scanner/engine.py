"""Scan orchestration: validate -> fetch -> TLS -> checks -> score."""
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

from ..risk import rank, score_finding, summarise
from .checks import run_all_checks
from .http_client import safe_get
from .safety import UnsafeTargetError, normalise_url, resolve_public

TIMEOUT, MAX_REDIRECTS, MAX_BODY = 8, 5, 65536


def tls_info(host, ips, timeout=TIMEOUT):
    """Fetch certificate details, connecting to an already-validated public IP."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((ips[0], 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                version = tls.version()
        expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        return {"state": "ok", "not_after": expiry.strftime("%Y-%m-%d"), "expiry": expiry,
                "days_left": (expiry - datetime.now(timezone.utc)).days, "protocol": version,
                "issuer": issuer.get("organizationName") or issuer.get("commonName", "unknown")}
    except ssl.SSLCertVerificationError as exc:
        return {"state": "verify_failed", "error": exc.verify_message or str(exc)}
    except ssl.SSLError as exc:
        return {"state": "verify_failed", "error": f"TLS handshake failed: {exc}"}
    except (OSError, socket.timeout) as exc:
        return {"state": "unreachable", "error": str(exc)}


def _failed(raw_url, message, started, profile):
    return {"status": "failed", "error": message, "input_url": raw_url, "profile": profile,
            "started_at": started, "finished_at": datetime.now(timezone.utc),
            "findings": [], "summary": summarise([]), "target": {}, "tls": {}}


def run_scan(raw_url, profile="standard"):
    started = datetime.now(timezone.utc)
    try:
        url = normalise_url(raw_url)
        host = urlparse(url).hostname
        ips = resolve_public(host)
    except UnsafeTargetError as exc:
        return _failed(raw_url, str(exc), started, profile)

    tls_error = None
    try:
        try:
            page = safe_get(url, TIMEOUT, MAX_REDIRECTS, MAX_BODY)
        except requests.exceptions.SSLError as exc:
            tls_error = str(exc)       # still collect headers, but record the problem
            page = safe_get(url, TIMEOUT, MAX_REDIRECTS, MAX_BODY, verify=False)
    except UnsafeTargetError as exc:
        return _failed(raw_url, f"Blocked during redirect: {exc}", started, profile)
    except requests.exceptions.TooManyRedirects as exc:
        return _failed(raw_url, str(exc), started, profile)
    except requests.exceptions.Timeout:
        return _failed(raw_url, "The website did not respond in time.", started, profile)
    except requests.exceptions.RequestException as exc:
        return _failed(raw_url, f"The website could not be reached: {exc}", started, profile)

    final = urlparse(page["final_url"])
    headers = {k.lower(): v for k, v in page["headers"].items()}
    ctx = {"final_url": page["final_url"], "scheme": final.scheme, "status_code": page["status_code"],
           "headers": headers, "set_cookies": page["set_cookies"], "chain": page["chain"],
           "tls": {"state": "skipped"}, "security_txt": {"state": "skipped"}}

    final_host = final.hostname
    try:
        final_ips = resolve_public(final_host)
    except UnsafeTargetError:
        final_ips = ips
    ctx["tls"] = tls_info(final_host, final_ips)

    if profile != "quick":
        base = f"{final.scheme}://{final.netloc}"
        try:
            txt = safe_get(base + "/.well-known/security.txt", TIMEOUT, MAX_REDIRECTS, MAX_BODY,
                           read_body=True, verify=False)
            body = txt["body"].decode("utf-8", "ignore").lower()
            if txt["status_code"] == 200 and "contact:" in body:
                ctx["security_txt"] = {"state": "found", "status": 200}
            elif txt["status_code"] == 200:
                ctx["security_txt"] = {"state": "no_contact", "status": 200}
            else:
                ctx["security_txt"] = {"state": "missing", "status": txt["status_code"]}
        except (UnsafeTargetError, requests.exceptions.RequestException) as exc:
            ctx["security_txt"] = {"state": "error", "error": str(exc)}

    scored = rank([score_finding(f) for f in run_all_checks(ctx, profile)])
    tls = ctx["tls"]
    return {
        "status": "completed", "error": None, "input_url": raw_url, "profile": profile,
        "started_at": started, "finished_at": datetime.now(timezone.utc),
        "target": {"domain": final_host, "final_url": page["final_url"], "scheme": final.scheme,
                   "status_code": page["status_code"], "ips": final_ips,
                   "response_time_ms": int(page["elapsed"] * 1000),
                   "redirect_chain": page["chain"], "server_header": headers.get("server", ""),
                   "tls_verify_error": tls_error},
        "tls": tls, "findings": scored, "summary": summarise(scored),
    }