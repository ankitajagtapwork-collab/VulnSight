import re
from io import BytesIO
from urllib.parse import urlparse

from flask import Blueprint, abort, flash, redirect, send_file, url_for
from flask_login import current_user, login_required

from ..audit import log_action
from ..extensions import db
from ..models import Scan
from ..reports.pdf import build_pdf
from ..scanner.safety import UnsafeTargetError, normalise_url, resolve_public
from ..scanner.zap import ZapError, run_zap_baseline, zap_available
from ..zap_service import add_zap_findings

bp = Blueprint("reports", __name__, url_prefix="/reports")


def _owned_scan(scan_id):
    scan = db.session.get(Scan, scan_id)
    if not scan or scan.user_id != current_user.id:
        abort(404)
    return scan


@bp.route("/<int:scan_id>/pdf")
@login_required
def download(scan_id):
    scan = _owned_scan(scan_id)
    if scan.status != "completed":
        flash("A report can only be generated for a completed scan.", "warning")
        return redirect(url_for("scans.detail", scan_id=scan.id))
    pdf = build_pdf(scan)
    log_action("report_downloaded", f"scan #{scan.id} {scan.domain}")
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", scan.domain or "website")
    return send_file(BytesIO(pdf), mimetype="application/pdf", as_attachment=True,
                     download_name=f"SECURESCAN_{name}_{scan.id}.pdf")


@bp.route("/<int:scan_id>/zap", methods=["POST"])
@login_required
def zap_scan(scan_id):
    scan = _owned_scan(scan_id)
    back = redirect(url_for("scans.detail", scan_id=scan.id))
    if scan.is_demo or scan.status != "completed":
        flash("ZAP can only be added to a completed, real scan.", "warning")
        return back
    if not zap_available():
        flash("OWASP ZAP is not available. It needs Docker Desktop to be installed and running. "
              "The Python scan results are unaffected.", "warning")
        log_action("zap_unavailable", f"scan #{scan.id}")
        return back
    try:
        url = normalise_url(scan.final_url)
        resolve_public(urlparse(url).hostname)
    except UnsafeTargetError as exc:
        flash(f"ZAP scan blocked: {exc}", "danger")
        return back
    log_action("zap_started", url)
    try:
        findings = run_zap_baseline(url)
    except ZapError as exc:
        log_action("zap_error", str(exc)[:500])
        flash(f"OWASP ZAP could not complete: {exc}", "danger")
        return back
    add_zap_findings(scan, findings)
    log_action("zap_completed", f"scan #{scan.id}: {len(findings)} alert(s)")
    flash(f"Imported {len(findings)} alert(s) from the OWASP ZAP baseline scan.", "success")
    return back