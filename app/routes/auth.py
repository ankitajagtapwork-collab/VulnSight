from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import func, or_

from ..audit import log_action
from ..extensions import db
from ..forms import LoginForm, RegisterForm
from ..models import User

bp = Blueprint("auth", __name__)


def _safe_next(target):
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return None


@bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))
    form = RegisterForm()
    if form.validate_on_submit():
        user = User(username=form.username.data.strip(), email=form.email.data.strip().lower())
        user.set_password(form.password.data)
        user.role = "admin" if User.query.count() == 0 else "user"
        db.session.add(user)
        db.session.commit()
        log_action("register", f"New account: {user.username} ({user.role})", user_id=user.id)
        flash("Account created. Please sign in.", "success")
        return redirect(url_for("auth.login"))
    return render_template("auth/register.html", form=form)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))
    form = LoginForm()
    if form.validate_on_submit():
        ident = form.identifier.data.strip()
        user = User.query.filter(or_(func.lower(User.username) == ident.lower(),
                                     User.email == ident.lower())).first()
        if user and user.check_password(form.password.data):
            login_user(user, remember=form.remember.data)
            log_action("login", "Signed in", user_id=user.id)
            return redirect(_safe_next(request.args.get("next")) or url_for("dashboard.index"))
        log_action("login_failed", f"Failed sign-in for '{ident[:60]}'", user_id=user.id if user else None)
        flash("Invalid username/email or password.", "danger")
    return render_template("auth/login.html", form=form)


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    log_action("logout", "Signed out")
    logout_user()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))