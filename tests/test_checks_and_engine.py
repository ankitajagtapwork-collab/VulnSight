import requests
from app.scanner import engine
from app.scanner.checks import run_all_checks


def ctx(**over):
    base = {"final_url": "https://example.test/", "scheme": "https", "status_code": 200,
            "headers": {"server": "nginx/1.18.0", "x-powered-by": "PHP/7.4"},
            "set_cookies": ["sid=abc; Path=/"], "chain": [{"url": "https://example.test/", "status": 200}],
            "tls": {"state": "ok", "days_left": 200, "not_after": "2030-01-01", "issuer": "Test CA"},
            "security_txt": {"state": "missing", "status": 404}}
    base.update(over)
    return base


def keys(findings):
    return {f["key"] for f in findings}


def test_missing_headers_cookies_and_disclosure_detected():
    k = keys(run_all_checks(ctx()))
    for expected in ("missing_csp", "missing_hsts", "missing_referrer", "missing_xcto",
                     "missing_framing", "cookie_no_secure", "cookie_no_httponly",
                     "cookie_no_samesite", "server_version_disclosure", "header_disclosure",
                     "missing_security_txt"):
        assert expected in k


def test_secure_site_has_no_header_findings():
    headers = {"content-security-policy": "default-src 'self'", "strict-transport-security": "max-age=31536000",
               "x-content-type-options": "nosniff", "x-frame-options": "DENY",
               "referrer-policy": "no-referrer", "permissions-policy": "camera=()", "server": "nginx"}
    found = run_all_checks(ctx(headers=headers, set_cookies=[], security_txt={"state": "found"}))
    assert found == []


def test_http_site_flagged_and_hsts_skipped():
    k = keys(run_all_checks(ctx(scheme="http", final_url="http://example.test/")))
    assert "no_https" in k and "missing_hsts" not in k


def test_tls_failure_modes():
    assert "tls_invalid" in keys(run_all_checks(ctx(tls={"state": "verify_failed", "error": "certificate has expired"})))
    assert "tls_expiring" in keys(run_all_checks(ctx(tls={"state": "ok", "days_left": 5, "not_after": "x", "issuer": "y"})))
    nc = [f for f in run_all_checks(ctx(tls={"state": "unreachable", "error": "refused"})) if f["key"] == "tls_not_checked"]
    assert nc and nc[0]["observation"] == "not_completed"


def _patch_ok(monkeypatch):
    def fake_get(url, *a, **kw):
        return {"final_url": "https://example.test/", "status_code": 200, "headers": {"Server": "nginx"},
                "set_cookies": [], "chain": [{"url": url, "status": 200}], "elapsed": 0.12, "body": b""}
    monkeypatch.setattr(engine, "resolve_public", lambda h: ["93.184.216.34"])
    monkeypatch.setattr(engine, "safe_get", fake_get)
    monkeypatch.setattr(engine, "tls_info", lambda h, ips, timeout=8: {
        "state": "ok", "days_left": 90, "not_after": "2030-01-01", "issuer": "Test CA", "protocol": "TLSv1.3"})


def test_engine_completed_scan(monkeypatch):
    _patch_ok(monkeypatch)
    result = engine.run_scan("example.test")
    assert result["status"] == "completed"
    assert result["findings"] and result["summary"]["grade"] in "ABCDF"
    assert result["findings"][0]["priority"] == 1


def test_engine_unreachable_site(monkeypatch):
    monkeypatch.setattr(engine, "resolve_public", lambda h: ["93.184.216.34"])
    def boom(*a, **kw):
        raise requests.exceptions.ConnectionError("refused")
    monkeypatch.setattr(engine, "safe_get", boom)
    result = engine.run_scan("example.test")
    assert result["status"] == "failed" and "could not be reached" in result["error"]


def test_engine_blocks_private_targets():
    for target in ("http://127.0.0.1", "localhost", "http://192.168.0.1"):
        result = engine.run_scan(target)
        assert result["status"] == "failed" and result["findings"] == []