"""Merges OWASP ZAP findings into an existing scan and recalculates its ranking and score."""
from .extensions import db
from .models import ScanFinding, Vulnerability
from .risk import score_finding, summarise


def add_zap_findings(scan, raw_findings):
    for old in ScanFinding.query.filter_by(scan_id=scan.id, source="OWASP ZAP").all():
        db.session.delete(old)
    db.session.flush()

    for i, raw in enumerate(raw_findings, start=1):
        f = score_finding(raw)
        vuln = Vulnerability.query.filter_by(key=f["key"]).first()
        if not vuln:
            vuln = Vulnerability(key=f["key"], title=f["title"][:200], category=f["category"])
            db.session.add(vuln)
            db.session.flush()
        db.session.add(ScanFinding(
            scan_id=scan.id, vulnerability_id=vuln.id, finding_code=f"SS-{scan.id:04d}-Z{i:02d}",
            title=f["title"][:200], category=f["category"], severity=f["severity"],
            risk_score=f["risk_score"], priority=0, urgency=f["urgency"], observation=f["observation"],
            description=f["description"], evidence=f["evidence"], potential_impact=f["potential_impact"],
            remediation=f["remediation"], risk_explanation=f["risk_explanation"],
            source="OWASP ZAP", is_demo=False))
    db.session.flush()

    everything = ScanFinding.query.filter_by(scan_id=scan.id).all()
    everything.sort(key=lambda f: -f.risk_score)
    for rank, f in enumerate(everything, start=1):
        f.priority = rank
    summary = summarise([{"observation": f.observation, "severity": f.severity,
                          "risk_score": f.risk_score} for f in everything])
    scan.overall_risk = summary["overall_risk"]
    scan.security_score = summary["security_score"]
    scan.grade = summary["grade"]
    db.session.commit()