from datetime import datetime, timezone

import pytest

from app import create_app
from app.extensions import db
from app.risk import rank, score_finding, summarise
from app.scanner.checks import run_all_checks
from config import TestConfig


@pytest.fixture()
def app():
    application = create_app(TestConfig)
    yield application
    with application.app_context():
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


def _register_and_login(client, username="tester", email="t@example.com"):
    client.post("/register", data={"username": username, "email": email,
                                   "password": "Password123!", "confirm": "Password123!"},
                follow_redirects=True)
    client.post("/login", data={"identifier": username, "password": "Password123!"},
                follow_redirects=True)
    return client


@pytest.fixture()
def logged_in(client):
    return _register_and_login(client)


@pytest.fixture()
def second_user(app):
    return _register_and_login(app.test_client(), "other", "o@example.com")


@pytest.fixture()
def make_result():
    def build(url="https://example.test"):
        ctx = {"final_url": url + "/", "scheme": "https", "status_code": 200,
               "headers": {"server": "nginx/1.18.0"}, "set_cookies": ["sid=abc; Path=/"],
               "chain": [{"url": url, "status": 200}],
               "tls": {"state": "ok", "days_left": 90, "not_after": "2030-01-01", "issuer": "Test CA"},
               "security_txt": {"state": "missing", "status": 404}}
        scored = rank([score_finding(f) for f in run_all_checks(ctx)])
        now = datetime.now(timezone.utc)
        return {"status": "completed", "error": None, "input_url": url, "profile": "standard",
                "started_at": now, "finished_at": now,
                "target": {"domain": "example.test", "final_url": url + "/", "scheme": "https",
                           "status_code": 200, "ips": ["93.184.216.34"], "response_time_ms": 120,
                           "redirect_chain": [{"url": url, "status": 200}],
                           "server_header": "nginx/1.18.0", "tls_verify_error": None},
                "tls": {"state": "ok", "expiry": now, "not_after": "2030-01-01",
                        "days_left": 90, "issuer": "Test CA"},
                "findings": scored, "summary": summarise(scored)}
    return build