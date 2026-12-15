import json
from datetime import timedelta

from flask import (Blueprint, abort, current_app, flash, jsonify, redirect,
                   render_template, request, url_for)
from flask_login import current_user, login_required

from ..audit import log_action
from ..extensions import db
from ..models import Scan, ScanFinding, Target, utcnow
from ..risk import SEVERITIES
from ..scan_service import save_scan
from ..scanner.engine import run_scan
from ..stats import scored_findings, severity_counts

bp = Blueprint("scans", __name__, url_prefix="/scans")
PROFILES = ("quick", "standard")


def _owned_scan(scan_id):
    scan = db.session.get(Scan, scan_id)
    if not scan or scan.user_id != current_user.id:
        abort(404)
    return scan


@bp.route("/new")
@login_required
def new():
    targets = (Target.query.filter_by(owner_id=current_user.id, authorised=True)
               .order_by(Target.name).all())
    return render_template("scans/new.html", targets=targets,
                           preselect=request.args.get("target", type=int))


@bp.route("/run", methods=["POST"])
@login_required
def run():
    data = request.get_json(silent=True) or request.form
    profile = data.get("profile", "standard")
    if profile not in PROFILES:
        profile = "standard"

    target = None
    if data.get("target_id"):
        try:
            target = Target.query.filter_by(id=int(data["target_id"]), owner_id=current_user.id).first()
        except (TypeError, ValueError):
            target = None
        if not target or not target.authorised:
            return jsonify(error="That target was not found or is not marked as authorised."), 403
        url = target.url
    else:
        url = (data.get("url") or "").strip()
        if data.get("confirm_authorised") not in (True, "true", "on", "1", 1):
            return jsonify(error="You must confirm that you own this website or have permission to test it."), 400
        if not url:
            return jsonify(error="Please enter a website URL."), 400

    since = utcnow().replace(tzinfo=None) - timedelta(hours=1)
    recent = Scan.query.filter(Scan.user_id == current_user.id, Scan.started_at >= since).count()
    if recent >= current_app.config["SCANS_PER_HOUR"]:
        log_action("scan_rate_limited", f"Limit of {current_app.config['SCANS_PER_HOUR']}/hour reached")
        return jsonify(error="Scan limit reached (per hour). Please try again later."), 429

    log_action("scan_started", f"{url[:200]} (profile: {profile})")
    result = run_scan(url, profile)
    scan = save_scan(current_user.id, result, target.id if target else None)
    if scan.status == "completed":
        log_action("scan_completed", f"{scan.domain}: grade {scan.grade}, risk {scan.overall_risk}")
    else:
        log_action("scan_error", f"{url[:200]}: {scan.error}")
    return jsonify(scan_id=scan.id, status=scan.status, error=scan.error,
                   redirect=url_for("scans.detail", scan_id=scan.id))


@bp.route("/")
@login_required
def history():
    scope = "demo" if request.args.get("scope") == "demo" else "real"
    query = Scan.query.filter_by(user_id=current_user.id, is_demo=(scope == "demo"))
    target_id = request.args.get("target", type=int)
    if target_id:
        query = query.filter_by(target_id=target_id)
    scans = query.order_by(Scan.started_at.desc()).all()
    return render_template("scans/history.html", scans=scans, scope=scope, target_id=target_id,
                           completed=[s for s in scans if s.status == "completed"])


@bp.route("/<int:scan_id>")
@login_required
def detail(scan_id):
    scan = _owned_scan(scan_id)
    sev = request.args.get("severity", "")
    cat = request.args.get("category", "")
    sort = request.args.get("sort", "priority")
    scored = scored_findings(scan)
    skipped = [f for f in scan.findings if f.observation == "not_completed"]
    shown = [f for f in scored if (not sev or f.severity == sev) and (not cat or f.category == cat)]
    keys = {"priority": lambda f: f.priority,
            "score": lambda f: -f.risk_score,
            "severity": lambda f: (SEVERITIES.index(f.severity), -f.risk_score),
            "category": lambda f: (f.category, f.priority)}
    shown.sort(key=keys.get(sort, keys["priority"]))
    tls_days = None
    if scan.tls_expiry:
        tls_days = (scan.tls_expiry - utcnow().replace(tzinfo=None)).days
    return render_template("scans/detail.html", scan=scan, shown=shown, skipped=skipped,
                           total=len(scored), counts=severity_counts([scan]),
                           categories=sorted({f.category for f in scored}),
                           sev=sev, cat=cat, sort=sort, tls_days=tls_days,
                           chain=json.loads(scan.redirect_chain or "[]"))


@bp.route("/compare")
@login_required
def compare():
    a_id, b_id = request.args.get("a", type=int), request.args.get("b", type=int)
    if not a_id or not b_id or a_id == b_id:
        flash("Choose two different completed scans to compare.", "warning")
        return redirect(url_for("scans.history"))
    a, b = _owned_scan(a_id), _owned_scan(b_id)
    if a.started_at > b.started_at:
        a, b = b, a                                    # a = older baseline, b = newer
    fa = {f.vulnerability.key: f for f in scored_findings(a)}
    fb = {f.vulnerability.key: f for f in scored_findings(b)}
    return render_template(
        "scans/compare.html", a=a, b=b,
        new=[fb[k] for k in fb if k not in fa],
        resolved=[fa[k] for k in fa if k not in fb],
        persisting=[(fa[k], fb[k]) for k in fb if k in fa])


@bp.route("/<int:scan_id>/delete", methods=["POST"])
@login_required
def delete(scan_id):
    scan = _owned_scan(scan_id)
    label = f"#{scan.id} {scan.domain or scan.input_url}"
    db.session.delete(scan)
    db.session.commit()
    log_action("scan_deleted", label)
    flash("Scan deleted.", "info")
    return redirect(url_for("scans.history"))


@bp.route("/findings/<int:finding_id>/status", methods=["POST"])
@login_required
def finding_status(finding_id):
    finding = db.session.get(ScanFinding, finding_id)
    if not finding or finding.scan.user_id != current_user.id:
        abort(404)
    status = request.form.get("status", "")
    if status not in ("open", "resolved", "accepted"):
        abort(400)
    finding.status = status
    db.session.commit()
    log_action("finding_status", f"{finding.finding_code} -> {status}")
    flash(f"{finding.finding_code} marked as {status}.", "success")
    return redirect(url_for("scans.detail", scan_id=finding.scan_id) + f"#f{finding.id}")