"""Saves a scanner result into the database."""
import json
from urllib.parse import urlparse

from .extensions import db
from .models import Scan, ScanFinding, Vulnerability


def _naive(dt):
    return dt.replace(tzinfo=None) if dt else None


def _domain_from(url):
    try:
        return urlparse(url if "://" in url else "https://" + url).hostname
    except ValueError:
        return None


def save_scan(user_id, result, target_id=None, is_demo=False):
    target = result.get("target") or {}
    tls = result.get("tls") or {}
    summary = result["summary"]
    scan = Scan(
        user_id=user_id, target_id=target_id, input_url=result["input_url"][:2048],
        domain=target.get("domain") or _domain_from(result["input_url"]),
        final_url=target.get("final_url"), profile=result.get("profile", "standard"),
        status=result["status"], error=result.get("error"),
        status_code=target.get("status_code"), response_time_ms=target.get("response_time_ms"),
        server_header=(target.get("server_header") or "")[:255],
        tls_expiry=_naive(tls.get("expiry")),
        redirect_chain=json.dumps(target.get("redirect_chain", [])),
        overall_risk=summary["overall_risk"], security_score=summary["security_score"],
        grade=summary["grade"], is_demo=is_demo,
        started_at=_naive(result["started_at"]), finished_at=_naive(result["finished_at"]))
    db.session.add(scan)
    db.session.flush()

    for i, f in enumerate(result["findings"], start=1):
        vuln = Vulnerability.query.filter_by(key=f["key"]).first()
        if not vuln:
            vuln = Vulnerability(key=f["key"], title=f["title"][:200], category=f["category"])
            db.session.add(vuln)
            db.session.flush()
        db.session.add(ScanFinding(
            scan_id=scan.id, vulnerability_id=vuln.id, finding_code=f"SS-{scan.id:04d}-{i:02d}",
            title=f["title"][:200], category=f["category"], severity=f["severity"],
            risk_score=f["risk_score"], priority=f.get("priority", i), urgency=f.get("urgency"),
            observation=f["observation"], description=f["description"], evidence=f["evidence"],
            potential_impact=f["potential_impact"], remediation=f["remediation"],
            risk_explanation=f["risk_explanation"],
            source="DEMO DATA" if is_demo else f.get("source", "Python engine"),
            is_demo=is_demo))
    db.session.commit()
    return scan