"""SECURESCAN AI - Flask application factory."""
import importlib
from pathlib import Path

from flask import Flask, current_app, render_template

from config import Config
from .extensions import csrf, db, login_manager
from .risk import SEVERITIES

CSP = ("default-src 'self'; "
       "script-src 'self' https://cdn.jsdelivr.net; "
       "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
       "font-src 'self' https://cdnjs.cloudflare.com https://fonts.gstatic.com data:; "
       "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")

CORE_BLUEPRINTS = ["auth", "dashboard", "targets", "scans", "settings"]
OPTIONAL_BLUEPRINTS = ["analytics", "reports", "demo"]   # added in Part 3


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)
    Path(app.root_path).parent.joinpath("instance").mkdir(exist_ok=True)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)

    for name in CORE_BLUEPRINTS + OPTIONAL_BLUEPRINTS:
        try:
            module = importlib.import_module(f"app.routes.{name}")
        except ModuleNotFoundError as exc:
            if name in CORE_BLUEPRINTS or exc.name != f"app.routes.{name}":
                raise
            continue
        app.register_blueprint(module.bp)

    @app.template_filter("fmt")
    def fmt(value, pattern="%d %b %Y, %H:%M"):
        return value.strftime(pattern) if value else "-"

    @app.context_processor
    def inject():
        return {"SEVERITIES": SEVERITIES,
                "has_endpoint": lambda name: name in current_app.view_functions}

    @app.after_request
    def security_headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        resp.headers.setdefault("Content-Security-Policy", CSP)
        return resp

    messages = {403: "You do not have permission to view this page.",
                404: "The page you requested could not be found.",
                429: "Too many requests. Please wait and try again.",
                500: "Something went wrong on our side."}

    def make_handler(code):
        def handler(error):
            if code == 500:
                db.session.rollback()
            return render_template("errors/error.html", code=code, message=messages[code]), code
        return handler

    for code in messages:
        app.register_error_handler(code, make_handler(code))

    with app.app_context():
        from . import models  # noqa: F401  (registers tables)
        db.create_all()
    return app