from sqlalchemy import inspect

from app.extensions import db
from app.models import User
from app.routes import scans as scans_routes
from app.stats import dashboard_data


def fake_scan(client, monkeypatch, make_result, url="https://example.test"):
    monkeypatch.setattr(scans_routes, "run_scan", lambda u, p: make_result(u))
    resp = client.post("/scans/run", json={"url": url, "profile": "standard",
                                           "confirm_authorised": True})
    assert resp.status_code == 200
    return resp.get_json()["scan_id"]


def test_database_initialised(app):
    with app.app_context():
        tables = set(inspect(db.engine).get_table_names())
    assert {"users", "targets", "scans", "vulnerabilities", "scan_findings", "audit_logs"} <= tables


def test_protected_routes_redirect_to_login(client):
    for path in ("/dashboard", "/scans/", "/targets/", "/settings/"):
        resp = client.get(path)
        assert resp.status_code == 302 and "/login" in resp.headers["Location"]


def test_register_login_and_dashboard_render(logged_in):
    resp = logged_in.get("/dashboard")
    assert resp.status_code == 200 and b"SECURE" in resp.data


def test_first_user_is_admin_and_duplicates_rejected(app, logged_in):
    with app.app_context():
        assert User.query.filter_by(username="tester").first().role == "admin"
    again = app.test_client().post("/register", data={
        "username": "tester", "email": "x@example.com",
        "password": "Password123!", "confirm": "Password123!"})
    assert b"already" in again.data


def test_wrong_password_rejected(client, logged_in):
    other = client.application.test_client()
    resp = other.post("/login", data={"identifier": "tester", "password": "wrong-pass"})
    assert b"Invalid" in resp.data


def test_scan_requires_authorisation_confirmation(logged_in):
    resp = logged_in.post("/scans/run", json={"url": "https://example.test"})
    assert resp.status_code == 400


def test_full_scan_flow_history_and_detail(logged_in, monkeypatch, make_result):
    scan_id = fake_scan(logged_in, monkeypatch, make_result)
    detail = logged_in.get(f"/scans/{scan_id}")
    assert detail.status_code == 200 and b"Content-Security-Policy" in detail.data
    assert b"example.test" in logged_in.get("/scans/").data
    filtered = logged_in.get(f"/scans/{scan_id}?severity=CRITICAL")
    assert filtered.status_code == 200


def test_private_target_is_blocked_and_recorded_as_failed(logged_in):
    resp = logged_in.post("/scans/run", json={"url": "http://127.0.0.1",
                                              "confirm_authorised": True})
    body = resp.get_json()
    assert resp.status_code == 200 and body["status"] == "failed"
    assert b"not a public" in logged_in.get(f"/scans/{body['scan_id']}").data



def test_dashboard_statistics_come_from_database(app, logged_in, monkeypatch, make_result):
    fake_scan(logged_in, monkeypatch, make_result)

    with app.app_context():
        uid = User.query.filter_by(username="tester").first().id
        data = dashboard_data(uid)

        assert data["stats"]["scans"] == 1
        assert data["stats"]["websites"] == 1
        assert data["stats"]["vulnerabilities"] > 0

        assert dashboard_data(uid, demo=True)["stats"]["scans"] == 0


def test_compare_and_delete(logged_in, monkeypatch, make_result):
    first = fake_scan(logged_in, monkeypatch, make_result)
    second = fake_scan(logged_in, monkeypatch, make_result)
    assert b"Compare" in logged_in.get(f"/scans/compare?a={first}&b={second}").data
    logged_in.post(f"/scans/{first}/delete")
    assert logged_in.get(f"/scans/{first}").status_code == 404


def test_other_users_cannot_access_scans(logged_in, second_user, monkeypatch, make_result):
    scan_id = fake_scan(logged_in, monkeypatch, make_result)
    assert second_user.get(f"/scans/{scan_id}").status_code == 404
    assert second_user.post(f"/scans/{scan_id}/delete").status_code == 404


def test_target_management(logged_in):
    ok = logged_in.post("/targets/new", data={"name": "My Site", "url": "example.test",
                                              "notes": "", "authorised": "y"},
                        follow_redirects=True)
    assert b"My Site" in ok.data
    bad = logged_in.post("/targets/new", data={"name": "Bad", "url": "example.test", "notes": ""})
    assert b"confirm you are authorised" in bad.data


def test_audit_log_records_scan_events(logged_in, monkeypatch, make_result):
    fake_scan(logged_in, monkeypatch, make_result)
    page = logged_in.get("/settings/logs").data
    assert b"scan_started" in page and b"scan_completed" in page


def test_security_headers_present(client):
    resp = client.get("/login")
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]