"""Database models: Users, Targets, Scans, Vulnerabilities (catalogue),
ScanFindings and AuditLogs."""
from datetime import datetime, timezone

from flask_login import UserMixin
from sqlalchemy.orm import validates
from werkzeug.security import check_password_hash, generate_password_hash

from .extensions import db, login_manager


def utcnow():
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(40), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user")  # user | admin
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    targets = db.relationship("Target", backref="owner", cascade="all, delete-orphan")
    scans = db.relationship("Scan", backref="user", cascade="all, delete-orphan")
    logs = db.relationship("AuditLog", backref="user")

    @validates("email")
    def _validate_email(self, key, value):
        value = (value or "").strip().lower()
        if "@" not in value or "." not in value.split("@")[-1]:
            raise ValueError("Invalid email address")
        return value

    @validates("username")
    def _validate_username(self, key, value):
        value = (value or "").strip()
        if not 3 <= len(value) <= 40:
            raise ValueError("Username must be 3-40 characters")
        return value

    def set_password(self, password):
        if len(password or "") < 8:
            raise ValueError("Password must be at least 8 characters")
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self):
        return self.role == "admin"


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


class Target(db.Model):
    __tablename__ = "targets"
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    name = db.Column(db.String(80), nullable=False)
    url = db.Column(db.String(2048), nullable=False)
    notes = db.Column(db.Text, default="")
    authorised = db.Column(db.Boolean, nullable=False, default=False)  # owner confirmed permission
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    scans = db.relationship("Scan", backref="target", cascade="all, delete-orphan")

    @validates("url")
    def _validate_url(self, key, value):
        value = (value or "").strip()
        if not value.lower().startswith(("http://", "https://")):
            raise ValueError("Target URL must start with http:// or https://")
        return value


class Scan(db.Model):
    __tablename__ = "scans"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    target_id = db.Column(db.Integer, db.ForeignKey("targets.id"), nullable=True, index=True)
    input_url = db.Column(db.String(2048), nullable=False)
    domain = db.Column(db.String(255), index=True)
    final_url = db.Column(db.String(2048))
    profile = db.Column(db.String(20), nullable=False, default="standard")
    status = db.Column(db.String(20), nullable=False, default="running")  # running|completed|failed
    error = db.Column(db.Text)
    status_code = db.Column(db.Integer)
    response_time_ms = db.Column(db.Integer)
    server_header = db.Column(db.String(255))
    tls_expiry = db.Column(db.DateTime)
    redirect_chain = db.Column(db.Text)       # JSON text
    overall_risk = db.Column(db.Float, default=0.0)
    security_score = db.Column(db.Float, default=100.0)
    grade = db.Column(db.String(2), default="A")
    is_demo = db.Column(db.Boolean, nullable=False, default=False)  # DEMO DATA flag
    started_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)
    finished_at = db.Column(db.DateTime)

    findings = db.relationship("ScanFinding", backref="scan", cascade="all, delete-orphan",
                               order_by="ScanFinding.priority")


class Vulnerability(db.Model):
    """Catalogue entry for each kind of check (one row per check key)."""
    __tablename__ = "vulnerabilities"
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(60), unique=True, nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    category = db.Column(db.String(60), nullable=False, index=True)

    findings = db.relationship("ScanFinding", backref="vulnerability")


class ScanFinding(db.Model):
    __tablename__ = "scan_findings"
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id"), nullable=False, index=True)
    vulnerability_id = db.Column(db.Integer, db.ForeignKey("vulnerabilities.id"), nullable=False)
    finding_code = db.Column(db.String(30), nullable=False)       # e.g. SS-0012-03
    title = db.Column(db.String(200), nullable=False)
    category = db.Column(db.String(60), nullable=False, index=True)
    severity = db.Column(db.String(20), nullable=False, index=True)
    risk_score = db.Column(db.Float, nullable=False, default=0.0)
    priority = db.Column(db.Integer, nullable=False, default=0)
    urgency = db.Column(db.String(60))
    observation = db.Column(db.String(20), nullable=False)        # confirmed|potential|not_completed
    description = db.Column(db.Text)
    evidence = db.Column(db.Text)
    potential_impact = db.Column(db.Text)
    remediation = db.Column(db.Text)
    risk_explanation = db.Column(db.Text)
    source = db.Column(db.String(40), default="Python engine")    # Python engine | OWASP ZAP | DEMO DATA
    is_demo = db.Column(db.Boolean, nullable=False, default=False)
    status = db.Column(db.String(20), nullable=False, default="open")  # open|resolved|accepted
    detected_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class AuditLog(db.Model):
    __tablename__ = "audit_logs"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    action = db.Column(db.String(60), nullable=False, index=True)  # login, scan_started, scan_completed, error...
    detail = db.Column(db.Text, default="")
    ip_address = db.Column(db.String(45))
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)