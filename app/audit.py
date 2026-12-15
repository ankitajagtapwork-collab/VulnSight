from flask import request
from flask_login import current_user

from .extensions import db
from .models import AuditLog


def log_action(action, detail="", user_id=None):
    """Record an audit-log entry (activity, scan start/finish, errors)."""
    if user_id is None and current_user and current_user.is_authenticated:
        user_id = current_user.id
    db.session.add(AuditLog(user_id=user_id, action=action, detail=(detail or "")[:1000],
                            ip_address=request.remote_addr))
    db.session.commit()