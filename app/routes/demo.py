from flask import Blueprint, flash, redirect, url_for
from flask_login import current_user, login_required

from ..audit import log_action
from ..demo import clear_demo, load_demo

bp = Blueprint("demo", __name__, url_prefix="/demo")


@bp.route("/load", methods=["POST"])
@login_required
def load():
    count = load_demo(current_user.id)
    log_action("demo_loaded", f"{count} sample scans (DEMO DATA)")
    flash("Demo data loaded. Everything in this mode is labelled DEMO DATA.", "success")
    return redirect(url_for("dashboard.index", scope="demo"))


@bp.route("/clear", methods=["POST"])
@login_required
def clear():
    clear_demo(current_user.id)
    log_action("demo_cleared", "Demo data removed")
    flash("Demo data removed.", "info")
    return redirect(url_for("dashboard.index", scope="demo"))