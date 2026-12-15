from flask import Blueprint, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from ..stats import dashboard_data

bp = Blueprint("dashboard", __name__)


@bp.route("/")
def home():
    return redirect(url_for("dashboard.index" if current_user.is_authenticated else "auth.login"))


@bp.route("/dashboard")
@login_required
def index():
    scope = "demo" if request.args.get("scope") == "demo" else "real"
    data = dashboard_data(current_user.id, demo=(scope == "demo"))
    return render_template("dashboard.html", scope=scope, **data)