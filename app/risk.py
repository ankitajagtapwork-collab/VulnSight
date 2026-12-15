"""Risk prioritisation engine.

Methodology (a custom, transparent model - NOT an official CVSS score):

    risk_score = Impact (1-5) x Likelihood (1-5) x 4 x Exposure x Confidence

    Exposure   : public 1.0 | limited 0.7 | internal 0.4
    Confidence : confirmed 1.0 | potential 0.8
    Maximum possible score = 100.

Severity bands: CRITICAL >= 75, HIGH >= 50, MEDIUM >= 25, LOW >= 10,
otherwise INFORMATIONAL.  Findings marked "not_completed" are never scored.

Overall risk = min(100, 0.6 x highest score + 0.1 x sum of all other scores).
Security score = 100 - overall risk.  Grade: A >= 90, B >= 80, C >= 70, D >= 60, else F.
"""

EXPOSURE = {"public": 1.0, "limited": 0.7, "internal": 0.4}
CONFIDENCE = {"confirmed": 1.0, "potential": 0.8}
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
BANDS = [("CRITICAL", 75), ("HIGH", 50), ("MEDIUM", 25), ("LOW", 10)]
URGENCY = {
    "CRITICAL": "Fix immediately (within 24 hours)",
    "HIGH": "Fix within 7 days",
    "MEDIUM": "Fix within 30 days",
    "LOW": "Fix in the next maintenance cycle",
    "INFORMATIONAL": "Awareness only - no urgent action",
}


def classify(score):
    for name, threshold in BANDS:
        if score >= threshold:
            return name
    return "INFORMATIONAL"


def score_finding(finding, exposure="public"):
    """Return a copy of the finding with risk_score, severity, urgency and
    risk_explanation added."""
    f = dict(finding)
    if f["observation"] == "not_completed":
        f.update(risk_score=0.0, severity="INFORMATIONAL", urgency="Re-run the check",
                 risk_explanation="This check could not be completed, so it is not scored.")
        return f
    exp = EXPOSURE[exposure]
    conf = CONFIDENCE[f["observation"]]
    score = round(f["impact"] * f["likelihood"] * 4 * exp * conf, 1)
    severity = classify(score)
    f["risk_score"] = score
    f["severity"] = severity
    f["urgency"] = URGENCY[severity]
    f["risk_explanation"] = (
        f"Impact {f['impact']}/5 x Likelihood {f['likelihood']}/5 x 4 x Exposure {exp} "
        f"x Confidence {conf} ({f['observation']}) = {score}, which falls in the {severity} band."
    )
    return f


def grade_for(security_score):
    for letter, minimum in (("A", 90), ("B", 80), ("C", 70), ("D", 60)):
        if security_score >= minimum:
            return letter
    return "F"


def summarise(scored_findings):
    """Aggregate scored findings into counts, overall risk, security score and grade."""
    counted = [f for f in scored_findings if f["observation"] != "not_completed"]
    counts = {s: 0 for s in SEVERITIES}
    for f in counted:
        counts[f["severity"]] += 1
    scores = sorted((f["risk_score"] for f in counted), reverse=True)
    overall = 0.0
    if scores:
        overall = min(100.0, 0.6 * scores[0] + 0.1 * sum(scores[1:]))
    overall = round(overall, 1)
    security = round(100 - overall, 1)
    return {"counts": counts, "overall_risk": overall,
            "security_score": security, "grade": grade_for(security),
            "total_findings": len(counted)}


def rank(scored_findings):
    """Sort by risk score (highest first) and add a 1-based priority number."""
    ordered = sorted(scored_findings, key=lambda f: f["risk_score"], reverse=True)
    for i, f in enumerate(ordered, start=1):
        f["priority"] = i
    return ordered