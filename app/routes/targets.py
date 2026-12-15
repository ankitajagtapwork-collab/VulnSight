from flask import Blueprint, abort, flash, redirect, render_template, url_for
from flask_login import current_user, login_required

from ..audit import log_action
from ..extensions import db
from ..forms import TargetForm
from ..models import Scan, Target
from ..scanner.safety import normalise_url

bp = Blueprint("targets", __name__, url_prefix="/targets")


def _owned(target_id):
    target = db.session.get(Target, target_id)
    if not target or target.owner_id != current_user.id:
        abort(404)
    return target


@bp.route("/")
@login_required
def index():
    rows = []
    for t in Target.query.filter_by(owner_id=current_user.id).order_by(Target.created_at.desc()).all():
        rows.append({"target": t, "count": Scan.query.filter_by(target_id=t.id).count(),
                     "last": Scan.query.filter_by(target_id=t.id).order_by(Scan.started_at.desc()).first()})
    return render_template("targets/list.html", rows=rows)


@bp.route("/new", methods=["GET", "POST"])
@login_required
def add():
    form = TargetForm()
    if form.validate_on_submit():
        target = Target(owner_id=current_user.id, name=form.name.data.strip(),
                        url=normalise_url(form.url.data), notes=form.notes.data or "",
                        authorised=True)
        db.session.add(target)
        db.session.commit()
        log_action("target_added", f"{target.name} - {target.url}")
        flash("Target added.", "success")
        return redirect(url_for("targets.index"))
    return render_template("targets/form.html", form=form, title="Add authorised target")


@bp.route("/<int:target_id>/edit", methods=["GET", "POST"])
@login_required
def edit(target_id):
    target = _owned(target_id)
    form = TargetForm(obj=target)
    if form.validate_on_submit():
        target.name = form.name.data.strip()
        target.url = normalise_url(form.url.data)
        target.notes = form.notes.data or ""
        target.authorised = True
        db.session.commit()
        log_action("target_edited", f"{target.name} - {target.url}")
        flash("Target updated.", "success")
        return redirect(url_for("targets.index"))
    return render_template("targets/form.html", form=form, title="Edit target")


@bp.route("/<int:target_id>/delete", methods=["POST"])
@login_required
def delete(target_id):
    target = _owned(target_id)
    name = target.name
    db.session.delete(target)
    db.session.commit()
    log_action("target_deleted", name)
    flash("Target and its scan history were removed.", "info")
    return redirect(url_for("targets.index"))