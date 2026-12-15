from app.extensions import db
from app.models import Scan, ScanFinding, User
from app.reports.pdf import build_pdf
from app.routes import reports as reports_routes
from app.routes import scans as scans_routes
from app.scanner.zap import parse_zap_report
from app.stats import dashboard_data

SAMPLE_ZAP = {"site": [{"alerts": [
    {"pluginid": "10038", "name": "CSP Header Not Set", "riskcode": "2", "riskdesc": "Medium (High)",
     "desc": "<p>The CSP header is missing.</p>", "solution": "<p>Set a CSP.</p>",
     "instances": [{"uri": "https://example.test/"}]},
    {"pluginid": "10020", "name": "Missing Anti-clickjacking Header", "riskcode": "3", "riskdesc": "High (Medium)",
     "desc": "<p>No framing protection.</p>", "solution": "<p>Add X-Frame-Options.</p>", "instances": []}]}]}


def run_fake_scan(client, monkeypatch, make_result):
    monkeypatch.setattr(scans_routes, "run_scan", lambda u, p: make_result(u))
    resp = client.post("/scans/run", json={"url": "https://example.test", "profile": "standard",
                                           "confirm_authorised": True})
    return resp.get_json()["scan_id"]


def uid(app):
    return User.query.filter_by(username="tester").first().id


def test_pdf_download(logged_in, monkeypatch, make_result):
    sid = run_fake_scan(logged_in, monkeypatch, make_result)
    resp = logged_in.get(f"/reports/{sid}/pdf")
    assert resp.status_code == 200 and resp.mimetype == "application/pdf"
    assert resp.data.startswith(b"%PDF-") and len(resp.data) > 2000


def test_pdf_builder_direct(app, logged_in, monkeypatch, make_result):
    sid = run_fake_scan(logged_in, monkeypatch, make_result)
    with app.app_context():
        assert build_pdf(db.session.get(Scan, sid)).startswith(b"%PDF-")


def test_pdf_not_available_to_other_users(logged_in, second_user, monkeypatch, make_result):
    sid = run_fake_scan(logged_in, monkeypatch, make_result)
    assert second_user.get(f"/reports/{sid}/pdf").status_code == 404


def test_demo_data_is_labelled_and_separate(app, logged_in):
    logged_in.post("/demo/load")
    with app.app_context():
        demo, real = dashboard_data(uid(app), demo=True), dashboard_data(uid(app))
        assert demo["stats"]["websites"] == 3 and demo["stats"]["scans"] == 5
        assert real["stats"]["scans"] == 0
        findings = ScanFinding.query.all()
        assert findings and all(f.source == "DEMO DATA" and f.is_demo for f in findings)
    assert b"DEMO DATA" in logged_in.get("/dashboard?scope=demo").data
    logged_in.post("/demo/clear")
    with app.app_context():
        assert dashboard_data(uid(app), demo=True)["stats"]["scans"] == 0


def test_demo_pdf_is_labelled(app, logged_in):
    logged_in.post("/demo/load")
    with app.app_context():
        scan = Scan.query.filter_by(is_demo=True).first()
        sid = scan.id
    assert logged_in.get(f"/reports/{sid}/pdf").data.startswith(b"%PDF-")


def test_analytics_pages_render(logged_in):
    assert logged_in.get("/analytics/").status_code == 200
    logged_in.post("/demo/load")
    page = logged_in.get("/analytics/?scope=demo")
    assert page.status_code == 200 and b"analytics-data" in page.data


def test_parse_zap_report():
    found = parse_zap_report(SAMPLE_ZAP)
    assert len(found) == 2 and all(f["source"] == "OWASP ZAP" for f in found)
    assert found[0]["observation"] == "potential" and "<p>" not in found[0]["description"]
    assert found[1]["impact"] == 5


def test_zap_route_handles_missing_docker(logged_in, monkeypatch, make_result):
    monkeypatch.setattr(reports_routes, "zap_available", lambda: False)
    sid = run_fake_scan(logged_in, monkeypatch, make_result)
    resp = logged_in.post(f"/reports/{sid}/zap", follow_redirects=True)
    assert resp.status_code == 200 and b"Docker" in resp.data


def test_zap_import_updates_ranking_and_source(app, logged_in, monkeypatch, make_result):
    monkeypatch.setattr(reports_routes, "zap_available", lambda: True)
    monkeypatch.setattr(reports_routes, "resolve_public", lambda h: ["93.184.216.34"])
    monkeypatch.setattr(reports_routes, "run_zap_baseline", lambda url: parse_zap_report(SAMPLE_ZAP))
    sid = run_fake_scan(logged_in, monkeypatch, make_result)
    logged_in.post(f"/reports/{sid}/zap")
    with app.app_context():
        scan = db.session.get(Scan, sid)
        assert "OWASP ZAP" in {f.source for f in scan.findings}
        assert sorted(f.priority for f in scan.findings) == list(range(1, len(scan.findings) + 1))
    assert logged_in.get(f"/reports/{sid}/pdf").data.startswith(b"%PDF-")