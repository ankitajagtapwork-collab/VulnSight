"""Demo mode: clearly labelled sample websites and findings (DEMO DATA).

The sample sites use the reserved .example domain and are never contacted. Their findings are
produced by the real checks and risk engine from hand-written sample observations, then saved
with is_demo=True so they can never be confused with real scan results."""
from datetime import datetime, timedelta, timezone

from .extensions import db
from .models import Scan
from .risk import rank, score_finding, summarise
from .scan_service import save_scan
from .scanner.checks import run_all_checks

SECURE = {"content-security-policy": "default-src 'self'",
          "strict-transport-security": "max-age=31536000; includeSubDomains",
          "x-content-type-options": "nosniff", "x-frame-options": "DENY",
          "referrer-policy": "strict-origin-when-cross-origin", "permissions-policy": "camera=()"}
GOOD_COOKIE = "sid=demo; Path=/; Secure; HttpOnly; SameSite=Strict"


def _ctx(domain, scheme="https", headers=None, cookies=None, tls=None, txt=None):
    url = f"{scheme}://{domain}/"
    return {"final_url": url, "scheme": scheme, "status_code": 200, "headers": headers or {},
            "set_cookies": cookies or [], "chain": [{"url": url, "status": 200}],
            "tls": tls or {"state": "ok", "days_left": 200, "not_after": "2027-06-30", "issuer": "Demo CA"},
            "security_txt": txt or {"state": "found", "status": 200}}


MISSING_TXT = {"state": "missing", "status": 404}
SCENARIOS = [
    ("shop.demo.example", 12, _ctx("shop.demo.example",
        headers={"server": "nginx/1.14.0", "x-powered-by": "Express"},
        cookies=["session=abc123; Path=/", "cart=1; Path=/"],
        tls={"state": "verify_failed", "error": "certificate has expired (demo)"}, txt=MISSING_TXT)),
    ("shop.demo.example", 2, _ctx("shop.demo.example",
        headers={"server": "nginx", "strict-transport-security": SECURE["strict-transport-security"],
                 "x-content-type-options": "nosniff", "x-frame-options": "DENY"},
        cookies=["session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"],
        tls={"state": "ok", "days_left": 60, "not_after": "2027-02-13", "issuer": "Demo CA"}, txt=MISSING_TXT)),
    ("bank.demo.example", 9, _ctx("bank.demo.example",
        headers={**{k: v for k, v in SECURE.items() if k != "permissions-policy"}, "server": "nginx"},
        cookies=[GOOD_COOKIE])),
    ("bank.demo.example", 1, _ctx("bank.demo.example", headers={**SECURE, "server": "nginx"}, cookies=[GOOD_COOKIE])),
    ("blog.demo.example", 6, _ctx("blog.demo.example", scheme="http",
        headers={"server": "Apache/2.4.29 (Ubuntu)", "x-powered-by": "PHP/5.6.40"},
        cookies=["PHPSESSID=xyz; path=/"],
        tls={"state": "unreachable", "error": "Connection refused (demo)"}, txt=MISSING_TXT)),
]


def clear_demo(user_id):
    for scan in Scan.query.filter_by(user_id=user_id, is_demo=True).all():
        db.session.delete(scan)
    db.session.commit()


def load_demo(user_id):
    """Replace this user's demo data with the sample scans. Returns the number created."""
    clear_demo(user_id)
    now = datetime.now(timezone.utc)
    for domain, days_ago, ctx in SCENARIOS:
        started = now - timedelta(days=days_ago, hours=2)
        scored = rank([score_finding(f) for f in run_all_checks(ctx, "standard")])
        tls = dict(ctx["tls"])
        if tls["state"] == "ok":
            tls["expiry"] = started + timedelta(days=tls["days_left"])
        result = {
            "status": "completed", "error": None, "input_url": f"{ctx['scheme']}://{domain}/",
            "profile": "standard", "started_at": started, "finished_at": started + timedelta(seconds=4),
            "target": {"domain": domain, "final_url": ctx["final_url"], "scheme": ctx["scheme"],
                       "status_code": 200, "response_time_ms": 180 + days_ago * 7,
                       "redirect_chain": ctx["chain"], "server_header": ctx["headers"].get("server", "")},
            "tls": tls, "findings": scored, "summary": summarise(scored)}
        save_scan(user_id, result, None, is_demo=True)
    return len(SCENARIOS)