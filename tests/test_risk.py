from app.risk import classify, grade_for, rank, score_finding, summarise


def finding(impact, likelihood, obs="confirmed"):
    return {"key": "x", "impact": impact, "likelihood": likelihood, "observation": obs}


def test_classification_boundaries():
    assert classify(75) == "CRITICAL"
    assert classify(74.9) == "HIGH"
    assert classify(50) == "HIGH"
    assert classify(25) == "MEDIUM"
    assert classify(10) == "LOW"
    assert classify(9.9) == "INFORMATIONAL"


def test_score_formula_confirmed_and_potential():
    assert score_finding(finding(5, 4))["risk_score"] == 80.0
    assert score_finding(finding(3, 3, "potential"))["risk_score"] == 28.8
    assert "Impact 5/5" in score_finding(finding(5, 4))["risk_explanation"]


def test_not_completed_is_not_scored():
    s = score_finding(finding(5, 5, "not_completed"))
    assert s["risk_score"] == 0.0
    assert summarise([s])["total_findings"] == 0


def test_summary_and_grade():
    assert summarise([]) == {"counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0,
                                        "INFORMATIONAL": 0},
                             "overall_risk": 0.0, "security_score": 100.0, "grade": "A",
                             "total_findings": 0}
    s = summarise([score_finding(finding(5, 4))])
    assert s["overall_risk"] == 48.0 and s["grade"] == "F"
    assert grade_for(95) == "A" and grade_for(85) == "B" and grade_for(10) == "F"


def test_rank_orders_highest_first():
    ranked = rank([score_finding(finding(1, 2)), score_finding(finding(5, 4))])
    assert ranked[0]["priority"] == 1 and ranked[0]["risk_score"] == 80.0