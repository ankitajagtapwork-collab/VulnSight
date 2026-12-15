"""Statistics computed from real database records (used by dashboard and analytics)."""
from collections import OrderedDict
from datetime import timedelta

from .models import Scan, utcnow
from .risk import SEVERITIES, grade_for


def user_scans(user_id, demo=False):
    return (Scan.query.filter_by(user_id=user_id, is_demo=demo)
            .order_by(Scan.started_at.desc()).all())


def scored_findings(scan):
    return [f for f in scan.findings if f.observation != "not_completed"]


def latest_per_domain(scans):
    """Newest completed scan for each website (so repeat scans are not double-counted)."""
    seen = OrderedDict()
    for s in scans:  # scans are newest-first
        if s.status == "completed" and s.domain and s.domain not in seen:
            seen[s.domain] = s
    return list(seen.values())


def severity_counts(scans):
    counts = {s: 0 for s in SEVERITIES}
    for scan in scans:
        for f in scored_findings(scan):
            counts[f.severity] += 1
    return counts


def dashboard_data(user_id, demo=False):
    scans = user_scans(user_id, demo)
    latest = latest_per_domain(scans)
    counts = severity_counts(latest)
    avg = round(sum(s.security_score for s in latest) / len(latest), 1) if latest else None

    today = utcnow().replace(tzinfo=None).date()
    days = [today - timedelta(days=i) for i in range(13, -1, -1)]
    per_day = {d: 0 for d in days}
    for s in scans:
        if s.started_at.date() in per_day:
            per_day[s.started_at.date()] += 1

    recent_completed = sorted([s for s in scans if s.status == "completed"],
                              key=lambda s: s.started_at)[-10:]
    stats = {"websites": len(latest), "scans": len(scans), "counts": counts,
             "vulnerabilities": sum(counts.values()), "avg_score": avg,
             "avg_grade": grade_for(avg) if avg is not None else "-"}
    chart = {"severity_labels": SEVERITIES,
             "severity_values": [counts[s] for s in SEVERITIES],
             "history_labels": [d.strftime("%d %b") for d in days],
             "history_values": [per_day[d] for d in days],
             "trend_labels": [s.started_at.strftime("%d %b %H:%M") for s in recent_completed],
             "trend_findings": [len(scored_findings(s)) for s in recent_completed],
             "trend_risk": [s.overall_risk for s in recent_completed]}
    return {"stats": stats, "chart": chart, "recent": scans[:8]}