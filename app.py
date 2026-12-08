import hmac
import math
import os
import secrets
import sqlite3
import threading
import time
from urllib.parse import urlsplit

from flask import Flask, flash, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from config import ConfigError, get_config
from services.alert_policy import ALERT_STATUSES
from services.database_service import (
    create_admin,
    get_active_deployment,
    get_admin_by_username,
    get_detection_stats,
    get_log_filter_options,
    initialize_database,
    list_admins,
    list_alerts,
    list_system_logs,
    log_system_event,
    store_classified_flow,
    update_alert_status,
)
from services.home_chatter import is_chatter_alert
from services.live_monitor_service import (
    LiveMonitorError,
    get_options,
    get_status,
    pause_session,
    resume_session,
    start_session,
    stop_session,
)
from services.simulation_service import (
    SimulationServiceError,
    get_simulation_schema,
    run_simulation,
)

SETUP_HELP = (
    "This installation is not set up yet. Double-click ALGOGUARD.cmd and press Set up, then "
    "Settings. By hand: run SETUP_ALGOGUARD.cmd, or copy .env.example to "
    ".env, then enter the project URL and publishable key your administrator gave you as "
    "NEXT_PUBLIC_SUPABASE_URL and NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY "
    "(docs/ANALYST_GUIDE.md). An older installation that still keeps its records in the "
    "local database can set ALGOGUARD_DB_MODE=sqlite until it is moved to the cloud "
    "(docs/migration/05e-cutover.md)."
)


def _startup_config():
    """The configuration to serve with; cloud mode without its settings is refused."""
    cfg = get_config()
    if cfg.db_mode == "supabase" and not cfg.cloud_configured:
        raise ConfigError(SETUP_HELP)
    return cfg


app = Flask(__name__)
# Flask's cookie settings are fixed for this app instance. Services read the
# current config at use time so test path overrides do not need module reloads.
try:
    _cfg = _startup_config()
except ConfigError as _error:
    if __name__ == "__main__":
        # A setup problem is a message for the person starting the app, not a traceback.
        raise SystemExit(f"AlgoGuard cannot start.\n{_error}") from None
    raise
app.config["SECRET_KEY"] = _cfg.secret_key or secrets.token_hex(32)
app.config["SECRET_KEY_EPHEMERAL"] = _cfg.secret_key_ephemeral
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = _cfg.secure_cookies
app.config["SAVED_MODEL_FOLDER"] = str(_cfg.saved_model_folder)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
app.config["CLOUD_MODE"] = False

ADMIN_ROLES = _cfg.admin_roles

_DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_urlsafe(32))

# Failed sign-ins are limited per account and per client address, so a password
# cannot be guessed from another machine when ALGOGUARD_HOST exposes the console.
LOGIN_ATTEMPT_WINDOW_SECONDS = 15 * 60
LOGIN_ATTEMPTS_PER_ACCOUNT = 5
LOGIN_ATTEMPTS_PER_ADDRESS = 20
_MAX_TRACKED_LOGIN_KEYS = 4096
_login_failures = {}
_login_failures_lock = threading.Lock()
_monotonic = time.monotonic


def ensure_runtime_folders():
    cfg = get_config()
    for folder in (cfg.saved_model_folder, cfg.database_folder, cfg.capture_folder):
        os.makedirs(folder, exist_ok=True)


def current_admin_id():
    return session.get("admin_id")


def current_admin_role():
    return session.get("admin_role")


def _safe_next_url(next_url):
    if not next_url:
        return url_for("dashboard")
    try:
        parsed = urlsplit(next_url)
    except ValueError:
        return url_for("dashboard")
    if (
        parsed.scheme
        or parsed.netloc
        or not next_url.startswith("/")
        or next_url.startswith("//")
        or "\\" in next_url
        or any(character in next_url for character in ("\r", "\n"))
    ):
        return url_for("dashboard")
    return next_url


def _login_failure_keys(username):
    address = request.remote_addr or "unknown"
    return (
        (("account", address, username.casefold()), LOGIN_ATTEMPTS_PER_ACCOUNT),
        (("address", address), LOGIN_ATTEMPTS_PER_ADDRESS),
    )


def _recent_failures_locked(key, now):
    recent = [
        stamp
        for stamp in _login_failures.get(key, ())
        if now - stamp < LOGIN_ATTEMPT_WINDOW_SECONDS
    ]
    if recent:
        _login_failures[key] = recent
    else:
        _login_failures.pop(key, None)
    return recent


def _login_retry_after(username):
    """Seconds until this address may try this account again; 0 when allowed."""
    now = _monotonic()
    wait = 0.0
    with _login_failures_lock:
        for key, limit in _login_failure_keys(username):
            recent = _recent_failures_locked(key, now)
            if len(recent) >= limit:
                wait = max(wait, LOGIN_ATTEMPT_WINDOW_SECONDS - (now - recent[-limit]))
    return math.ceil(wait)


def _record_login_failure(username):
    """Count one failed sign-in; True when it starts a lockout."""
    now = _monotonic()
    locked = False
    with _login_failures_lock:
        if len(_login_failures) >= _MAX_TRACKED_LOGIN_KEYS:
            for key in list(_login_failures):
                _recent_failures_locked(key, now)
        for key, limit in _login_failure_keys(username):
            recent = _recent_failures_locked(key, now)
            recent.append(now)
            _login_failures[key] = recent
            locked = locked or len(recent) == limit
    return locked


def _clear_login_failures(username):
    with _login_failures_lock:
        _login_failures.pop(_login_failure_keys(username)[0][0], None)


def csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = csrf_token


def csp_nonce():
    if not hasattr(g, "csp_nonce"):
        g.csp_nonce = secrets.token_urlsafe(18)
    return g.csp_nonce


app.jinja_env.globals["csp_nonce"] = csp_nonce


def _log(
    module,
    action,
    status,
    message=None,
    run_id=None,
    dataset_filename=None,
    model_name=None,
    prediction_id=None,
):
    return log_system_event(
        current_admin_id(),
        module,
        action,
        status,
        request.remote_addr,
        message=message,
        run_id=run_id,
        dataset_filename=dataset_filename,
        model_name=model_name,
        prediction_id=prediction_id,
    )


def _execute_prediction(payload, log_module):
    schema = get_simulation_schema()
    deployment = schema.get("deployment") or {}
    _log(
        log_module,
        "prediction_started",
        "Started",
        message="Manual prediction started.",
        run_id=deployment.get("run_id"),
        model_name=deployment.get("model_name"),
    )

    try:
        result = run_simulation(payload)
        is_attack = result["prediction"] == "Attack"
        _, prediction_id, alert_id = store_classified_flow(
            result["flow_data"],
            "simulation",
            result["model_id"],
            result["prediction"],
            result["confidence"],
            deployment_id=result["deployment_id"],
            model_name=result["deployed_model_name"],
            latency_ms=result["latency_ms"],
            create_alert=is_attack,
            alert_description=f"Attack predicted by {result['deployed_model_name']}.",
            attack_probability=result["attack_probability"],
        )

        if is_attack:
            _log(
                log_module,
                "attack_predicted",
                "Warning",
                message="Manual traffic record classified as Attack.",
                run_id=result["source_run_id"],
                model_name=result["deployed_model_name"],
                prediction_id=prediction_id,
            )
            _log(
                "Alerts",
                "alert_created",
                "Success",
                message=f"Alert {alert_id} created for prediction {prediction_id}.",
                run_id=result["source_run_id"],
                model_name=result["deployed_model_name"],
                prediction_id=prediction_id,
            )
        else:
            _log(
                log_module,
                "normal_predicted",
                "Success",
                message="Manual traffic record classified as Normal.",
                run_id=result["source_run_id"],
                model_name=result["deployed_model_name"],
                prediction_id=prediction_id,
            )

        result["prediction_id"] = prediction_id
        result["alert_id"] = alert_id
        result["alert_created"] = alert_id is not None
        _log(
            log_module,
            "prediction_completed",
            "Success",
            message=(f"Prediction {prediction_id} completed in {result['latency_ms']:.3f} ms."),
            run_id=result["source_run_id"],
            model_name=result["deployed_model_name"],
            prediction_id=prediction_id,
        )
        return result
    except Exception as error:
        _log(
            log_module,
            "prediction_failed",
            "Failed",
            message=str(error),
            run_id=deployment.get("run_id"),
            model_name=deployment.get("model_name"),
        )
        raise


JSON_ENDPOINTS = {
    "predict_api",
    "monitor_start",
    "monitor_pause",
    "monitor_resume",
    "monitor_stop",
    "monitor_status",
}


@app.before_request
def require_admin_login():
    public_endpoints = {"login", "static"}
    if request.endpoint in public_endpoints or request.endpoint is None:
        return None
    if current_admin_id():
        return None
    if request.endpoint in JSON_ENDPOINTS:
        return jsonify({"status": "error", "message": "Login required."}), 401
    return redirect(
        url_for("login", next=request.full_path if request.query_string else request.path)
    )


@app.before_request
def verify_csrf_token():
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return None

    expected = session.get("_csrf_token")
    provided = request.form.get("_csrf_token") or request.headers.get("X-CSRF-Token")
    if (
        expected
        and provided
        and provided.isascii()
        and hmac.compare_digest(str(expected), provided)
    ):
        return None

    if request.endpoint in JSON_ENDPOINTS:
        return jsonify({"status": "error", "message": "Invalid or expired request token."}), 400
    return "Invalid or expired request token.", 400


@app.after_request
def prevent_dynamic_page_caching(response):
    """Keep authenticated views out of browser history and intermediary caches."""
    if request.endpoint != "static":
        response.headers["Cache-Control"] = (
            "no-store, no-cache, must-revalidate, max-age=0, private"
        )
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        f"script-src 'self' 'nonce-{csp_nonce()}'; "
        "style-src 'self' 'unsafe-inline'; "
        "font-src 'self' data:; "
        "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), geolocation=(), microphone=()"
    return response


@app.before_request
def require_json_object():
    if request.method != "POST" or request.endpoint not in {"predict_api", "monitor_start"}:
        return None
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({
            "status": "error",
            "message": "Send a valid JSON object with Content-Type application/json.",
        }), 400
    g.json_payload = payload
    return None


@app.errorhandler(sqlite3.DatabaseError)
def database_error(error):
    app.logger.error("AlgoGuard database error: %s", error)
    try:
        log_system_event(
            current_admin_id(),
            "Database",
            "database_error",
            "Failed",
            request.remote_addr,
            message="A database operation failed.",
        )
    except sqlite3.DatabaseError:
        pass
    if request.endpoint in JSON_ENDPOINTS:
        return jsonify({"status": "error", "message": "A database operation failed."}), 500
    return render_template("error.html"), 500


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_admin_id():
        return redirect(url_for("dashboard"))

    next_url = request.args.get("next") or request.form.get("next") or ""
    username = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        retry_after = _login_retry_after(username)
        if retry_after:
            # The password is not checked while locked, so the response reveals nothing.
            minutes = max(1, math.ceil(retry_after / 60))
            flash(
                "Too many failed sign-in attempts. "
                f"Try again in {minutes} minute{'' if minutes == 1 else 's'}.",
                "danger",
            )
            return render_template("login.html", next_url=next_url, username=username), 429

        admin = get_admin_by_username(username)
        password_hash = admin["password_hash"] if admin else _DUMMY_PASSWORD_HASH
        password_valid = check_password_hash(password_hash, password)
        if admin and password_valid:
            _clear_login_failures(username)
            session.clear()
            csrf_token()
            session["admin_id"] = admin["admin_id"]
            session["admin_username"] = admin["username"]
            session["admin_role"] = admin["role"]
            _log(
                "Authentication",
                "login_successful",
                "Success",
                message=f"Admin {admin['username']} logged in.",
            )
            flash("Welcome back to AlgoGuard.", "success")
            return redirect(_safe_next_url(next_url))

        log_system_event(
            admin["admin_id"] if admin else None,
            "Authentication",
            "login_failed",
            "Failed",
            request.remote_addr,
            message=f"Failed login attempt for {username or 'unknown'}.",
        )
        if _record_login_failure(username):
            log_system_event(
                admin["admin_id"] if admin else None,
                "Authentication",
                "login_throttled",
                "Warning",
                request.remote_addr,
                message=(
                    f"Sign-in for {username or 'unknown'} blocked for "
                    f"{LOGIN_ATTEMPT_WINDOW_SECONDS // 60} minutes after repeated failures."
                ),
            )
        flash("Invalid username or password.", "danger")
    return render_template("login.html", next_url=next_url, username=username)


@app.route("/logout", methods=["POST"])
def logout():
    if current_admin_id():
        _log(
            "Authentication",
            "logout",
            "Success",
            message=f"Admin {session.get('admin_username')} logged out.",
        )
    session.clear()
    return redirect(url_for("login", logged_out="1"))


@app.route("/admins", methods=["GET", "POST"])
def manage_admins():
    if current_admin_role() != "Administrator":
        flash("Only Administrator accounts can manage admin users.", "danger")
        return redirect(url_for("dashboard"))

    form_data = {"username": "", "email": "", "role": "Analyst"}
    if request.method == "POST":
        form_data.update(
            username=request.form.get("username", "").strip(),
            email=request.form.get("email", "").strip(),
            role=request.form.get("role", "Analyst").strip(),
        )
        try:
            password = request.form.get("password", "")
            if password != request.form.get("confirm_password", ""):
                raise ValueError("Passwords do not match.")
            create_admin(form_data["username"], password, form_data["email"], form_data["role"])
            _log(
                "Admin Management",
                "admin_created",
                "Success",
                message=f"Created admin account {form_data['username']}.",
            )
            flash("New admin account created successfully.", "success")
            return redirect(url_for("manage_admins"))
        except ValueError as error:
            _log("Admin Management", "admin_creation_failed", "Failed", message=str(error))
            flash(str(error), "danger")

    return render_template(
        "admins.html",
        admins=list_admins(),
        form_data=form_data,
        role_options=ADMIN_ROLES,
    )


@app.route("/")
def dashboard():
    logs = list_system_logs(page=1, per_page=5)
    return render_template(
        "dashboard.html",
        active_deployment=get_active_deployment(),
        stats=get_detection_stats(),
        latest_alerts=list_alerts(limit=5),
        latest_logs=logs["items"],
    )


@app.route("/monitor")
def live_monitor():
    schema = get_simulation_schema()
    return render_template(
        "monitor.html",
        available=schema.get("available", False),
        unavailable_message=schema.get("message"),
        deployment=schema.get("deployment"),
        options=get_options(),
        initial_status=get_status(),
    )


def _monitor_json(callback, action, success_message):
    """Run one monitor control action and answer the page with JSON."""
    try:
        monitor_session = callback()
    except LiveMonitorError as error:
        _log("Live Monitor", f"{action}_failed", "Failed", message=str(error))
        return jsonify({"status": "error", "message": str(error)}), 409
    _log("Live Monitor", action, "Success", message=success_message)
    return jsonify({"status": "success", "session": monitor_session})


@app.route("/monitor/start", methods=["POST"])
def monitor_start():
    payload = g.json_payload
    defaults = get_options()["defaults"]
    return _monitor_json(
        lambda: start_session(
            current_admin_id(),
            source_type=payload.get("source_type", defaults["source_type"]),
            dataset=payload.get("dataset", defaults["dataset"]),
            capture_file=payload.get("capture_file"),
            interface=payload.get("interface"),
            speed=payload.get("speed", defaults["speed"]),
            order=payload.get("order", defaults["order"]),
            persist=payload.get("persist", defaults["persist"]),
        ),
        "monitor_start_requested",
        "Live monitoring session requested.",
    )


@app.route("/monitor/pause", methods=["POST"])
def monitor_pause():
    return _monitor_json(pause_session, "monitor_paused", "Live monitoring paused.")


@app.route("/monitor/resume", methods=["POST"])
def monitor_resume():
    return _monitor_json(resume_session, "monitor_resumed", "Live monitoring resumed.")


@app.route("/monitor/stop", methods=["POST"])
def monitor_stop():
    return _monitor_json(stop_session, "monitor_stop_requested", "Live monitoring stopped.")


@app.route("/monitor/status")
def monitor_status():
    return jsonify({
        "status": "success",
        **get_status(request.args.get("since", 0, type=int), request.args.get("session_id")),
    })


@app.route("/simulation", methods=["GET", "POST"])
def simulation_demo():
    schema = get_simulation_schema()
    form_data = {field["name"]: field.get("default", "") for field in schema.get("fields", [])}
    result = None
    if request.method == "POST":
        submitted = request.form.to_dict()
        submitted.pop("_csrf_token", None)
        form_data.update(submitted)
        try:
            result = _execute_prediction(submitted, "Prediction")
        except SimulationServiceError as error:
            flash(str(error), "danger")
        except Exception:
            # The detail is recorded in System Logs; it can include local file paths.
            flash("Prediction failed safely. See System Logs for details.", "danger")
    return render_template(
        "simulation.html",
        schema=schema,
        form_data=form_data,
        result=result,
    )


@app.route("/predict", methods=["POST"])
def predict_api():
    try:
        result = _execute_prediction(g.json_payload, "Prediction API")
        return jsonify({"status": "success", **result})
    except SimulationServiceError as error:
        return jsonify({"status": "error", "message": str(error)}), 400
    except Exception:
        return jsonify({"status": "error", "message": "Prediction failed safely."}), 500


@app.route("/alerts")
def alert_history():
    # Release 0.10: home-network chatter is folded after the other alerts, newest first in both.
    alerts, chatter = [], []
    for alert in list_alerts(limit=250):
        is_chatter = is_chatter_alert(alert.get("severity_level"), alert.get("description"))
        (chatter if is_chatter else alerts).append(alert)
    return render_template(
        "alerts.html", alerts=alerts, chatter_alerts=chatter, alert_statuses=ALERT_STATUSES
    )


@app.route("/alerts/<int:alert_id>/status", methods=["POST"])
def update_alert(alert_id):
    alert_status = request.form.get("alert_status", "")
    try:
        updated = update_alert_status(alert_id, alert_status)
    except ValueError as error:
        flash(str(error), "danger")
        return redirect(url_for("alert_history"))
    if not updated:
        flash(f"Alert #{alert_id} no longer exists.", "warning")
        return redirect(url_for("alert_history"))
    _log(
        "Alerts",
        "alert_status_changed",
        "Success",
        message=f"Alert {alert_id} marked {alert_status}.",
    )
    flash(f"Alert #{alert_id} marked {alert_status}.", "success")
    return redirect(url_for("alert_history"))


@app.route("/logs")
def system_logs():
    filters = {
        "date_from": request.args.get("date_from", "").strip(),
        "date_to": request.args.get("date_to", "").strip(),
        "module": request.args.get("module", "").strip(),
        "status": request.args.get("status", "").strip(),
        "model": request.args.get("model", "").strip(),
        "run_id": request.args.get("run_id", "").strip(),
        "search": request.args.get("search", "").strip(),
    }
    page = request.args.get("page", 1, type=int)
    return render_template(
        "logs.html",
        logs=list_system_logs(filters, page=page, per_page=25),
        filters=filters,
        filter_options=get_log_filter_options(),
    )


if _cfg.db_mode == "supabase":
    # The analyst application (default since Stage 6D.1). The SQLite routes
    # above stay importable for tests and tooling but are not served, and the
    # legacy business database is never opened or created: one run never mixes
    # local and cloud business records.
    from cloud_app import create_cloud_app

    legacy_app = app
    app = create_cloud_app(_cfg)
else:
    # Legacy local mode, only with an explicit ALGOGUARD_DB_MODE=sqlite.
    ensure_runtime_folders()
    initialize_database()


if __name__ == "__main__":
    if _cfg.db_mode == "sqlite":
        print("Legacy local mode (ALGOGUARD_DB_MODE=sqlite): records stay in "
              f"{_cfg.database_path} on this computer and are not uploaded.")
    # Safe local defaults: the debugger stays off and the server listens only on
    # this machine, because AlgoGuard now handles captured network traffic.
    # Set FLASK_DEBUG=1 while developing, and ALGOGUARD_HOST=0.0.0.0 only on a
    # network you control and intend to expose this prototype to.
    # threaded=True keeps the live monitor's status polling responsive while a
    # monitoring session is classifying flows in its background thread.
    app.run(
        debug=_cfg.debug,
        host=_cfg.host,
        port=_cfg.port,
        use_reloader=False,
        threaded=True,
    )
