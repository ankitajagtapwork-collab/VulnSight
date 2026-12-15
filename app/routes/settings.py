from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from ..audit import log_action
from ..extensions import db
from ..forms import ProfileForm
from ..models import AuditLog

bp = Blueprint("settings", __name__, url_prefix="/settings")

ACTIONS = ["login", "login_failed", "logout", "register", "scan_started", "scan_completed",
           "scan_error", "scan_rate_limited", "scan_deleted", "finding_status", "target_added",
           "target_edited", "target_deleted", "profile_updated"]


@bp.route("/", methods=["GET", "POST"])
@login_required
def index():
    form = ProfileForm(obj=current_user)
    if form.validate_on_submit():
        current_user.email = form.email.data.strip().lower()
        if form.new_password.data:
            current_user.set_password(form.new_password.data)
        db.session.commit()
        log_action("profile_updated", "Profile or password changed")
        flash("Profile updated.", "success")
        return redirect(url_for("settings.index"))
    cfg = current_app.config
    limits = [("Request timeout", f"{cfg['REQUEST_TIMEOUT']} seconds"),
              ("Maximum redirects", cfg["MAX_REDIRECTS"]),
              ("Maximum response body read", f"{cfg['MAX_BODY_BYTES'] // 1024} KB"),
              ("Scans per hour (per user)", cfg["SCANS_PER_HOUR"])]
    return render_template("settings/index.html", form=form, limits=limits)


@bp.route("/logs")
@login_required
def logs():
    show_all = current_user.is_admin and request.args.get("all") == "1"
    query = AuditLog.query
    if not show_all:
        query = query.filter_by(user_id=current_user.id)
    action = request.args.get("action", "")
    if action in ACTIONS:
        query = query.filter(AuditLog.action == action)
    rows = query.order_by(AuditLog.created_at.desc()).limit(200).all()
    return render_template("settings/logs.html", rows=rows, actions=ACTIONS,
                           action=action, show_all=show_all)