from collections import Counter
from datetime import timedelta

from flask import Blueprint, render_template, request
from flask_login import current_user, login_required

from ..models import utcnow
from ..risk import SEVERITIES
from ..stats import latest_per_domain, scored_findings, severity_counts, user_scans

bp = Blueprint("analytics", __name__, url_prefix="/analytics")


def analytics_data(user_id, demo=False):
    """All figures are computed from stored scan records."""
    all_scans = user_scans(user_id, demo)                       # newest first
    completed = [s for s in all_scans if s.status == "completed"]
    latest = latest_per_domain(all_scans)
    counts = severity_counts(latest)

    site_labels = [s.domain for s in latest]
    stacked = {sev: [sum(1 for f in scored_findings(s) if f.severity == sev) for s in latest]
               for sev in SEVERITIES}
    chronological = sorted(completed, key=lambda s: s.started_at)[-12:]

    common = {}
    for s in completed:
        for f in scored_findings(s):
            entry = common.setdefault(f.vulnerability.key,
                                      {"title": f.title, "severity": f.severity, "count": 0})
            entry["count"] += 1
    common_list = sorted(common.values(), key=lambda e: -e["count"])[:8]

    today = utcnow().replace(tzinfo=None).date()
    week_start = today - timedelta(days=today.weekday())
    weeks = [week_start - timedelta(weeks=i) for i in range(7, -1, -1)]
    per_week = {w: 0 for w in weeks}
    for s in all_scans:
        d = s.started_at.date()
        ws = d - timedelta(days=d.weekday())
        if ws in per_week:
            per_week[ws] += 1

    times = [s.response_time_ms for s in completed if s.response_time_ms is not None]
    activity = {
        "total": len(all_scans), "completed": len(completed),
        "failed": sum(1 for s in all_scans if s.status == "failed"),
        "avg_risk": round(sum(s.overall_risk for s in completed) / len(completed), 1) if completed else None,
        "avg_response_ms": int(sum(times) / len(times)) if times else None,
        "profiles": dict(Counter(s.profile for s in all_scans)),
    }
    chart = {
        "severity_labels": SEVERITIES, "severity_values": [counts[s] for s in SEVERITIES],
        "site_labels": site_labels, "site_stacked": stacked,
        "score_labels": site_labels, "score_values": [s.security_score for s in latest],
        "trend_labels": [f"{s.domain} {s.started_at.strftime('%d %b')}" for s in chronological],
        "trend_findings": [len(scored_findings(s)) for s in chronological],
        "trend_risk": [s.overall_risk for s in chronological],
        "common_labels": [e["title"] for e in common_list],
        "common_values": [e["count"] for e in common_list],
        "week_labels": [w.strftime("%d %b") for w in weeks],
        "week_values": [per_week[w] for w in weeks],
    }
    return {"activity": activity, "common": common_list, "chart": chart}


@bp.route("/")
@login_required
def index():
    scope = "demo" if request.args.get("scope") == "demo" else "real"
    data = analytics_data(current_user.id, demo=(scope == "demo"))
    return render_template("analytics.html", scope=scope, data=data, chart=data["chart"])