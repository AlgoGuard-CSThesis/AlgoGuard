"""Isolated cloud-pilot application (Stage 5D); never opens the legacy business database.

``app.py`` serves this application when ``ALGOGUARD_DB_MODE=supabase``. Every
read and write goes through the authenticated repository with the signed-in
user's token and the local installation's node ID; persistent detections go
through the bounded local outbox. No page falls back to SQLite, and no path
uses a privileged credential.

JSON API contract changes from the SQLite application (see
``docs/migration/05d-integration.md``):

* ``POST /predict`` answers with ``event_uuid`` and ``persistence``
  (``in_memory``, ``durable_pending``, ``dropped``, or ``rejected``);
  ``prediction_id``/``alert_id`` are ``null`` until upload is acknowledged.
  Poll ``GET /api/events/<event_uuid>`` for ``synced`` and the database IDs.
* Monitor status rows carry ``event_uuid``/``persistence`` and the session
  carries ``synchronization`` counts and ``upload`` state.
* JSON endpoints also accept ``Authorization: Bearer <access token>``
  (no cookie, no CSRF token); HTML pages accept only the browser session.
"""

from __future__ import annotations

import atexit
import hmac
import json
import secrets
import socket
import threading
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit
from uuid import UUID, uuid4, uuid5

from flask import Flask, abort, flash, g, jsonify, redirect, render_template, request, url_for
from flask import session as flask_session

from app_version import app_version
from cloud_auth import CloudAuth, MemorySession, MemorySessionInterface
from cloud_monitor import (
    CloudMonitor,
    LiveMonitorError,
    attack_scores_supported,
    attack_types_supported,
    chatter_supported,
    deployment_summary,
    directions_supported,
    flow_event,
)
from cloud_outbox import Outbox, restrict_owner
from cloud_repository import RepositoryError
from cloud_sync import SyncWorker, audit
from model_delivery import ActiveModelStore
from model_runtime import ModelDeliveryError, verify_manifest
from node_enrollment import local_node_id
from services.address_book import NAME_LENGTH, AddressBook
from services.alert_policy import ALERT_STATUSES
from services.attack_types import (
    ATTACK_TYPES,
    TYPE_FIELDS,
    TYPE_SCORES,
    UNAVAILABLE,
    UNCLEAR,
    load_type_part,
)
from services.firewall import Firewall
from services.live_monitor_service import get_options
from services.network_side import parse as parse_address
from services.network_side import place, remote_address
from services.password_policy import PASSWORD_RULE_TEXT, password_is_strong
from services.response_guide import LEVEL_OF, cloud_addresses, guide
from services.simulation_service import (
    SimulationServiceError,
    predict_with_artifact,
    schema_for_artifact,
)

# Keep Flask's request-local proxy while exposing the cloud session's extra fields.
session = cast(MemorySession, flask_session)

JSON_ENDPOINTS = {
    "predict_api",
    "event_status",
    "monitor_start",
    "monitor_pause",
    "monitor_resume",
    "monitor_stop",
    "monitor_status",
    "outbox_export",
    "report_json",
}
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
ERROR_MESSAGES = {
    "authentication": "Online login is required.",
    "permission": "Your account or this installation needs administrator approval. Give your "
                  "administrator the installation ID shown on the Dashboard.",
    "transient": "The cloud is unavailable. Pending records stay on this computer.",
    "conflict": "This request conflicts with an existing record.",
    "validation": "Check the submitted values.",
    "not_found": "The requested record is unavailable.",
}
ERROR_STATUS = {
    "authentication": 401,
    "permission": 403,
    "validation": 400,
    "conflict": 409,
    "not_found": 404,
}
PERSISTENCE_LABELS = {
    "session_only": "Session only (not stored)",
    "in_memory": "In memory only - not yet saved",
    "durable_pending": "Saved on this computer - pending upload",
    "synced": "Synced to the cloud",
    "dropped": "Not stored",
    "rejected": "Rejected by the cloud",
}
PAGE_SIZE = 50
LOG_PAGE_SIZE = 25
# A node whose last report the server received longer ago than this is shown as stale (6B.2).
STALE_AFTER_SECONDS = 180
# Retention (6B.3): initial targets, batch bounds, and the hosted plan's database size.
OPERATIONAL_DAYS = 30
REPORT_DAYS = 90
RETENTION_BATCH = 500
RETENTION_MAX_BATCHES = 20
DATABASE_LIMIT_BYTES = 500 * 1024 * 1024
MAX_OFFSET = 1_000_000

OwnerContext = namedtuple("OwnerContext", "user_id profile_id node_id")


@dataclass
class CloudServices:
    node_id: UUID
    auth: CloudAuth
    outbox: Outbox
    sync: SyncWorker
    models: ActiveModelStore
    monitor: CloudMonitor
    # Release 0.8: this PC's names for addresses, and its Windows Firewall blocks.
    address_book: AddressBook
    firewall: Firewall

    def close(self):
        self.monitor.shutdown()
        self.sync.close()
        self.outbox.close()


def build_services(cfg):
    state_dir = Path(cfg.state_dir)
    restrict_owner(state_dir)
    node_id = local_node_id(state_dir / "node-id")
    auth = CloudAuth(cfg.supabase_url, cfg.supabase_publishable_key, node_id)
    outbox = Outbox(state_dir / "outbox")
    sync = SyncWorker(auth, outbox)
    models = ActiveModelStore(state_dir / "models")
    monitor = CloudMonitor(auth, outbox, sync, models)
    sync.health = lambda context: node_health_report(context, outbox, models, monitor)
    book = AddressBook(state_dir / "address-book.json")
    monitor.address_name = lambda address: (book.get(address) or {}).get("name") or None
    return CloudServices(node_id, auth, outbox, sync, models, monitor, book, Firewall())


def node_health_report(context, outbox, models, monitor):
    """What an installation reports about itself (6B.2); no capture can be controlled remotely."""
    counts = outbox.counts(context)
    pinned = models.current
    deployment = pinned.manifest.get("deployment_id") if pinned is not None else None
    return {
        "app_version": app_version(),
        "deployment_id": int(deployment) if deployment else None,
        "capture_status": monitor.capture_state(),
        "pending_events": int(counts["pending"]) + int(counts["in_memory"] or 0),
        "dropped_events": int(counts["dropped"] or 0),
        "rejected_events": int(counts["rejected"]),
    }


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


def _parse_time(value):
    """A timezone-aware datetime for a timestamptz string, else None."""
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return stamp if stamp.tzinfo is not None else stamp.replace(tzinfo=timezone.utc)


def _utc_text(value):
    """Canonical 'YYYY-MM-DD HH:MM:SS UTC' for a timestamptz string, else None."""
    if not value:
        return None
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return str(value)
    if stamp.tzinfo is not None:
        stamp = stamp.astimezone(timezone.utc)
    return stamp.strftime("%Y-%m-%d %H:%M:%S UTC")


def _owner(identity):
    """Outbox ownership without a network call or a token."""
    return OwnerContext(identity.user_id, identity.profile_id, identity.node_id)


def _offset():
    return min(max(0, request.args.get("offset", 0, type=int)), MAX_OFFSET)


def _form_uuid(name="request_id"):
    try:
        return UUID(request.form.get(name, ""))
    except ValueError:
        raise RepositoryError("validation") from None


def _parallel(tasks):
    """Run independent cloud reads together; ~100 ms each from Manila to the pilot."""
    with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
        futures = {name: pool.submit(task) for name, task in tasks.items()}
    results = {}
    for name, future in futures.items():
        try:
            results[name] = future.result()
        except Exception as error:  # Returned for the caller to classify.
            results[name] = error
    return results


def _upload_delay(event_text, received):
    """Seconds between an event's own (UTC text) time and the server's receipt, else None."""
    try:
        event = datetime.strptime(str(event_text)[:19], "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return None
    stamp = _parse_time(received)
    if stamp is None:
        return None
    return (stamp - event.replace(tzinfo=timezone.utc)).total_seconds()


def _date_bounds(values):
    """Inclusive UTC text bounds from YYYY-MM-DD form values; invalid dates are cleared."""
    bounds = []
    for key, suffix in (("date_from", "00:00:00"), ("date_to", "23:59:59")):
        value = values.get(key, "")
        try:
            bounds.append(f"{datetime.strptime(value, '%Y-%m-%d'):%Y-%m-%d} {suffix}"
                          if value else None)
        except ValueError:
            flash("Dates must use the YYYY-MM-DD format.", "warning")
            values[key] = ""
            bounds.append(None)
    return tuple(bounds) if any(bounds) else None


TYPE_FILTERS = ATTACK_TYPES + (UNCLEAR,)
# Release 0.8 (spec 2026-11-30 sections 4.6 and 6.2).
ALERT_VIEWS = ("grouped", "list")
DIRECTION_TABS = ("incoming", "outgoing", "all")
SCAN_PORTS = 20  # an incident that touched this many ports looks like a port scan
CHATTER_GROUPS = 100  # release 0.10: the folded chatter group shows at most this many incidents
ADDRESS_PERIODS = {"1": 1, "7": 7, "30": 30}  # days shown on the Addresses page
BLOCK_OUTCOMES = {
    "done": "blocked on this PC, both ways. Undo it on the Blocked page.",
    "declined": "Windows did not get permission, so nothing was blocked.",
    "failed": "Windows Firewall did not take the rule, so nothing was blocked.",
    "refused": "AlgoGuard does not block this address.",
    "unavailable": "blocking works on Windows only.",
}
UNBLOCK_OUTCOMES = {
    "done": "unblocked on this PC.",
    "declined": "Windows did not get permission, so the block stays.",
    "failed": "Windows Firewall did not remove the rule, so the block stays.",
    "refused": "that is not an IP address.",
    "unavailable": "blocking works on Windows only.",
}


def _list_view(values):
    """The computer, date and attack-type choice of a list page, kept when an action returns."""
    kept = {}
    attack_type = (values.get("attack_type") or "").strip()
    if attack_type in TYPE_FILTERS:
        kept["attack_type"] = attack_type
    node = (values.get("node") or "").strip()
    if node == "all":
        kept["node"] = node
    elif node:
        try:
            kept["node"] = str(UUID(node))
        except ValueError:
            pass
    for key in ("date_from", "date_to"):
        value = (values.get(key) or "").strip()
        try:
            datetime.strptime(value, "%Y-%m-%d")
        except ValueError:
            continue
        kept[key] = value
    # Release 0.8: the view, the direction tab and an address filter come back too.
    for key, allowed in (("view", ALERT_VIEWS), ("direction", DIRECTION_TABS)):
        value = (values.get(key) or "").strip()
        if value in allowed:
            kept[key] = value
    address = parse_address((values.get("address") or "").strip() or None)
    if address is not None:
        kept["address"] = str(address)
    return kept


def _raise_first(results, names):
    for name in names:
        if isinstance(results[name], Exception):
            raise results[name]


def create_cloud_app(cfg, *, services=None, start_workers=True):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=secrets.token_hex(32),
        CLOUD_MODE=True,
        SESSION_COOKIE_NAME="algoguard_cloud_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=bool(cfg.secure_cookies),
        MAX_CONTENT_LENGTH=1024 * 1024,
    )
    session_interface = MemorySessionInterface()
    app.session_interface = session_interface
    services = services or build_services(cfg)
    app.extensions["algoguard_cloud"] = services
    if start_workers:
        services.sync.start()
        atexit.register(services.close)
        # Release 0.8: reading Windows Firewall takes a few seconds the first time.
        threading.Thread(target=services.firewall.warm, name="firewall-warm",
                         daemon=True).start()

    def csrf_token():
        token = session.get("_csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token

    def csp_nonce():
        if not hasattr(g, "csp_nonce"):
            g.csp_nonce = secrets.token_urlsafe(18)
        return g.csp_nonce

    def windows_asks():
        """Whether Windows will ask before a Block or Unblock (DEF-44)."""
        return services.firewall.asks_permission()

    app.jinja_env.globals.update(csrf_token=csrf_token, csp_nonce=csp_nonce,
                                 windows_asks=windows_asks)

    def wants_json():
        return request.endpoint in JSON_ENDPOINTS or g.get("bearer", False)

    def json_error(message, status):
        return jsonify({"status": "error", "message": message}), status

    # -- request pipeline ------------------------------------------------------

    @app.before_request
    def authenticate():
        g.bearer = False
        g.identity = None
        if request.endpoint in (None, "static"):
            return None
        header = request.headers.get("Authorization")
        if header is not None:
            if request.endpoint not in JSON_ENDPOINTS:
                return json_error("Bearer tokens are accepted by the JSON API only.", 400)
            scheme, _, token = header.partition(" ")
            if scheme != "Bearer" or not token.strip():
                return json_error("Send Authorization: Bearer <access token>.", 401)
            g.bearer = True
            # A fresh identity per request: one caller's token can never be
            # swapped into another request or into the browser session.
            g.identity = services.auth.authenticate_access(token.strip())
        else:
            identity = session.identity
            if identity is not None and not identity.active:
                session.identity = None
                identity = None
            g.identity = identity

        if request.endpoint != "login" and g.identity is None:
            if wants_json():
                return json_error("Online login required.", 401)
            target = request.full_path if request.query_string else request.path
            return redirect(url_for("login", next=target))

        if request.method in MUTATING_METHODS and not g.bearer:
            expected = session.get("_csrf_token")
            provided = request.form.get("_csrf_token") or request.headers.get("X-CSRF-Token")
            if not (
                expected
                and provided
                and provided.isascii()
                and hmac.compare_digest(str(expected), provided)
            ):
                if wants_json():
                    return json_error("Invalid or expired request token.", 400)
                return "Invalid or expired request token.", 400

        if g.identity is not None and request.endpoint != "login":
            g.repo = services.auth.repository(g.identity)
            if not g.bearer:
                session.update(
                    admin_id=g.identity.profile_id,
                    admin_username=g.identity.username,
                    admin_role=g.identity.display_role,
                )

        if request.method == "POST" and request.endpoint in {"predict_api", "monitor_start"}:
            payload = request.get_json(silent=True)
            if not isinstance(payload, dict):
                return json_error(
                    "Send a valid JSON object with Content-Type application/json.", 400
                )
            g.json_payload = payload
        return None

    @app.after_request
    def security_headers(response):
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

    @app.errorhandler(RepositoryError)
    def repository_error(error):
        message = ERROR_MESSAGES.get(error.category, "The cloud response could not be verified.")
        status = ERROR_STATUS.get(error.category, 503)
        renewal = (renew_sign_in() if error.category == "authentication" and not g.get("bearer")
                   else None)
        if renewal == "renewed":
            # The cloud refused a token that has not expired here (a revoked signing key, for
            # example) and the refresh token still works: the page or poll repeats (6C.1).
            if wants_json():
                return json_error("Your sign-in was renewed. Retrying.", 503)
            if request.method == "GET":
                return redirect(request.full_path if request.query_string else request.path)
            flash("Your sign-in was renewed. Repeat the last action.", "warning")
            return redirect(url_for("dashboard"))
        if renewal == "transient":
            # Renewal must wait for the cloud; the sign-in stays in place.
            message, status = ERROR_MESSAGES["transient"], 503
        elif error.category == "authentication" and not g.get("bearer"):
            session.identity = None
            if not wants_json():
                flash("Your sign-in ended. Log in online to continue.", "warning")
                return redirect(url_for("login"))
        if wants_json():
            return json_error(message, status)
        return render_template(
            "cloud_message.html", title="Connection or access needs attention", message=message,
            detail=None,
        ), status

    @app.errorhandler(ModelDeliveryError)
    def model_error(error):
        if wants_json():
            return json_error(str(error), 503)
        return render_template(
            "cloud_message.html", title="Model unavailable", message=str(error), icon="bi-cpu",
            detail="Models are published by the maintainer; this installation never trains.",
        ), 503

    @app.errorhandler(404)
    def not_found(_error):
        """An unknown address gets the console's own page, not the framework's (6D.4)."""
        if wants_json():
            return json_error("Not found.", 404)
        return render_template(
            "cloud_message.html", title="Page not found", icon="bi-signpost-split",
            message="There is no AlgoGuard page at this address.", detail=None,
        ), 404

    @app.errorhandler(LiveMonitorError)
    def monitor_error(error):
        return json_error(str(error), 409)

    @app.errorhandler(SimulationServiceError)
    def simulation_error(error):
        return json_error(str(error), 400)

    # -- helpers ---------------------------------------------------------------

    def renew_sign_in():
        """Renew a browser sign-in whose current token the cloud refused (6C.1).

        Returns ``renewed``, ``transient`` (try again when the cloud answers), or None when the
        sign-in has ended.
        """
        identity, repo = g.get("identity"), g.get("repo")
        if identity is None or repo is None or not identity.active:
            return None
        try:
            services.auth.repository(identity, refused=repo.context.access_token)
        except RepositoryError as error:
            return "transient" if error.retryable and identity.active else None
        return "renewed" if identity.active else None

    def end_identity(identity, action="logout"):
        """Stop the old capture, clear its tokens; its pending records stay its own."""
        services.monitor.stop_for_logout(identity)
        audit(services.outbox, _owner(identity), "Authentication", action, "Success",
              f"{identity.username} signed out of this installation.")
        services.sync.unregister(identity)
        services.auth.logout(identity)

    def node_scope(repo):
        """Which nodes a list shows (6B.1): ``?node=`` empty for this installation (the default),
        ``all`` for every node the account can see, or one of those nodes. Row security still
        decides what any choice returns, so a hand-edited URL shows nothing extra."""
        nodes = repo.list_records("node", page_size=100, all_visible_nodes=True).rows
        names = {row["node_id"]: row["display_name"] for row in nodes}
        local = str(services.node_id)
        wanted = request.args.get("node", "").strip()
        choice = {"value": "", "query": {}, "names": names,
                  "options": sorted(((node, name) for node, name in names.items() if node != local),
                                    key=lambda item: item[1].lower())}
        if wanted == "all":
            choice.update(value="all", query={"all_visible_nodes": True})
        elif wanted and wanted != local:
            try:
                node = str(UUID(wanted))
            except ValueError:
                node = None
            if node in names:
                choice.update(value=node, query={"node_id": UUID(node)})
            else:
                flash("That computer is not visible to this account; showing this computer.",
                      "warning")
        return choice

    def profile_names(repo, profile_ids):
        wanted = sorted({int(value) for value in profile_ids if value is not None})[:100]
        names = {value: f"Profile #{value}" for value in wanted}
        if wanted:
            try:
                rows = repo.list_records("profile", filters={"profile_id": wanted},
                                         page_size=100).rows
            except RepositoryError as error:
                if error.category == "authentication":
                    raise
                rows = ()
            names.update({row["profile_id"]: row.get("legacy_username") or row["username"]
                          for row in rows})
        return names

    def active_deployment(repo):
        """Display metadata for the active release without downloading its bytes."""
        rows = repo.list_records("model_manifest", filters={"status": "active"}).rows
        if len(rows) != 1:
            raise ModelDeliveryError("No model is published for this project yet. Tell your "
                                     "administrator; the maintainer publishes models.")
        manifest = dict(rows[0])
        verify_manifest(manifest)
        found = _parallel({
            "model": lambda: repo.list_records(
                "model_summary", filters={"model_id": manifest["model_id"]}).rows,
            "deployment": lambda: repo.list_records(
                "deployment_summary", filters={"deployment_id": manifest["deployment_id"]}).rows,
        })
        model = found["model"][0] if not isinstance(found["model"], Exception) and found[
            "model"] else {}
        deployment = found["deployment"][0] if not isinstance(
            found["deployment"], Exception) and found["deployment"] else {}
        filename = None
        if model.get("run_id"):
            try:
                runs = repo.list_records("training_summary",
                                         filters={"run_id": model["run_id"]}).rows
                filename = runs[0].get("filename") if runs else None
            except RepositoryError:
                filename = None
        return {
            **{key: model.get(key) for key in (
                "accuracy", "precision_score", "recall", "f1_score", "roc_auc", "fpr",
                "model_size", "model_type", "run_id")},
            "model_name": model.get("model_name") or "Stacking Ensemble",
            "deployment_id": manifest["deployment_id"],
            "deployed_at": _utc_text(manifest.get("activated_at")) or deployment.get("deployed_at"),
            "filename": filename,
        }

    def manual_prediction(pinned, deployment, payload):
        types, type_problem = load_type_part(pinned.artifact)
        outcome = predict_with_artifact(pinned.artifact, payload, types=types)
        event = flow_event(deployment, outcome, outcome["flow_data"], "simulation", None,
                           include_scores=attack_scores_supported(g.repo),
                           include_types=types is not None and attack_types_supported(g.repo))
        if outcome.get("type_error"):
            audit(services.outbox, g.repo.context, "Prediction", "attack_types_failed",
                  "Failure", f"The attack type was left out: {outcome['type_error']}",
                  deployment["model_name"])
        submitted = services.outbox.submit(g.repo.context, "manual", event, capped=False)
        persistence = submitted["persistence"]
        if persistence == "in_memory":
            persistence = services.outbox.wait_durable(event["event_uuid"], 1.0)
        services.sync.register(g.identity)
        return {
            "prediction": outcome["prediction"],
            "confidence": outcome["confidence"],
            "attack_probability": outcome["attack_probability"],
            "attack_score_band": outcome["attack_score_band"],
            "score_band_policy": outcome["score_band_policy"],
            "latency_ms": outcome["latency_ms"],
            "deployed_model_name": deployment["model_name"],
            "deployment_id": deployment["deployment_id"],
            "model_id": deployment["model_id"],
            "source_run_id": deployment.get("run_id"),
            "event_uuid": event["event_uuid"],
            "persistence": persistence,
            "persistence_label": PERSISTENCE_LABELS.get(persistence, persistence),
            "reason": submitted.get("reason"),
            "synced": False,
            "prediction_id": None,
            "alert_id": None,
            "alert_expected": outcome["prediction"] == "Attack"
            and persistence in ("in_memory", "durable_pending"),
            # Release 0.7: the attack type and what to do (manual entries have no endpoints,
            # so the guide offers no command).
            **{key: outcome.get(key) for key in TYPE_FIELDS},
            TYPE_SCORES: outcome.get(TYPE_SCORES),  # release 0.8.4: shown here, not uploaded
            "types_note": None if types else (type_problem or UNAVAILABLE),
            "guide": guide(outcome.get("attack_type"), outcome.get("attack_type_guess_1"),
                           outcome.get("attack_type_guess_2"), p1=outcome.get("attack_type_p1"),
                           p2=outcome.get("attack_type_p2"))
            if outcome["prediction"] == "Attack" else None,
        }

    # -- authentication --------------------------------------------------------

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET" and g.identity is not None and not g.bearer:
            return redirect(url_for("dashboard"))
        next_url = request.args.get("next") or request.form.get("next") or ""
        email = ""
        if request.method == "POST":
            email = request.form.get("email", "").strip()[:254]
            try:
                identity = services.auth.login(email, request.form.get("password", ""))
            except RepositoryError as error:
                if error.category == "transient":
                    flash("The cloud is unreachable. Online sign-in is required; a cached "
                          "model does not permit offline access.", "danger")
                else:
                    flash("Email or password was not accepted, or this account is not active.",
                          "danger")
                return render_template("login.html", next_url=next_url, username=email)
            previous = session.identity
            if previous is not None:
                end_identity(previous, "account_switched")
            session_interface.rotate(session)
            session.clear()
            session.identity = identity
            session["_csrf_token"] = secrets.token_urlsafe(32)
            session.update(admin_id=identity.profile_id, admin_username=identity.username,
                           admin_role=identity.display_role)
            repo = services.auth.repository(identity)
            host = (socket.gethostname() or "AlgoGuard installation").strip()
            try:
                repo.enroll(host[:100] or "AlgoGuard installation", host[:255] or None)
            except RepositoryError as error:
                if error.category == "authentication":
                    raise
                flash("Signed in, but this installation's enrollment could not be confirmed. "
                      "Reload the dashboard when the connection is stable.", "warning")
            services.sync.register(identity)
            audit(services.outbox, repo.context, "Authentication", "login_successful", "Success",
                  f"{identity.username} signed in on this installation.")
            flash("Welcome back to AlgoGuard.", "success")
            return redirect(_safe_next_url(next_url))
        return render_template("login.html", next_url=next_url, username=email)

    @app.post("/logout")
    def logout():
        end_identity(g.identity)
        session.identity = None
        session.clear()
        session_interface.forget(session)
        response = redirect(url_for("login", logged_out="1"))
        response.delete_cookie(app.config["SESSION_COOKIE_NAME"], path="/", httponly=True,
                               samesite="Lax", secure=app.config["SESSION_COOKIE_SECURE"])
        return response

    # -- pages -----------------------------------------------------------------

    @app.get("/")
    def dashboard():
        repo = g.repo
        results = _parallel({
            "stats": repo.statistics,
            "alerts": lambda: repo.list_records("alert_detail", page_size=5,
                                                descending=True).rows,
            "logs": lambda: repo.list_records("system_log", page_size=5, descending=True).rows,
            "approved": repo.node_access,
            "deployment": lambda: active_deployment(repo),
        })
        _raise_first(results, ("stats", "alerts", "logs"))
        stats = {
            "total_flows": 0, "attack_count": 0, "normal_count": 0, "alerts_open": 0,
            "alerts_total": 0, "avg_latency_ms": None, "last_prediction_at": None,
            **{key: value for key, value in (results["stats"] or {}).items()
               if value is not None},
        }
        total = stats["total_flows"] or 0
        stats["attack_ratio"] = (stats["attack_count"] / total * 100) if total else 0.0
        approved = results["approved"]
        if isinstance(approved, RepositoryError) and approved.category == "authentication":
            raise approved
        deployment = results["deployment"]
        model_message = None
        if isinstance(deployment, Exception):
            if isinstance(deployment, RepositoryError) and deployment.category == "authentication":
                raise deployment
            model_message = (str(deployment) if isinstance(deployment, ModelDeliveryError)
                             else "The active model could not be checked. Reconnect and retry.")
            deployment = None
        if deployment is not None:
            # The cloud record names the active model; check this installation can use it (the
            # verified cache Predict and Live Monitor load), so a corrupt copy is not "Deployed".
            try:
                services.models.resolve(g.repo)
            except ModelDeliveryError as error:
                model_message = str(error)
            except RepositoryError as error:
                if error.category == "authentication":
                    raise
                model_message = "The active model could not be checked. Reconnect and retry."
        return render_template(
            "dashboard.html",
            active_deployment=deployment,
            model_message=model_message,
            stats=stats,
            latest_alerts=results["alerts"],
            latest_logs=results["logs"],
            node_id=str(services.node_id),
            node_approved=None if isinstance(approved, Exception) else bool(approved),
            sync_status=services.outbox.counts(_owner(g.identity)),
            upload=services.sync.status(g.identity),
        )

    @app.get("/monitor")
    def live_monitor():
        deployment, message = None, None
        try:
            pinned = services.models.resolve(g.repo)
            deployment = deployment_summary(g.repo, pinned)
        except ModelDeliveryError as error:
            message = str(error)
        return render_template(
            "monitor.html",
            available=deployment is not None,
            unavailable_message=message,
            deployment=deployment,
            options=get_options(),
            initial_status=services.monitor.status(g.identity),
        )

    @app.post("/monitor/start")
    def monitor_start():
        payload = g.json_payload
        defaults = get_options()["defaults"]
        public = services.monitor.start(
            g.identity,
            source_type=payload.get("source_type", defaults["source_type"]),
            dataset=payload.get("dataset", defaults["dataset"]),
            capture_file=payload.get("capture_file"),
            interface=payload.get("interface"),
            speed=payload.get("speed", defaults["speed"]),
            order=payload.get("order", defaults["order"]),
            persist=payload.get("persist", defaults["persist"]),
        )
        return jsonify({"status": "success", "session": public})

    @app.post("/monitor/pause")
    def monitor_pause():
        return jsonify({"status": "success", "session": services.monitor.pause(g.identity)})

    @app.post("/monitor/resume")
    def monitor_resume():
        return jsonify({"status": "success", "session": services.monitor.resume(g.identity)})

    @app.post("/monitor/stop")
    def monitor_stop():
        return jsonify({"status": "success", "session": services.monitor.stop(g.identity)})

    @app.get("/monitor/status")
    def monitor_status():
        return jsonify({
            "status": "success",
            **services.monitor.status(
                g.identity, request.args.get("since", 0, type=int),
                request.args.get("session_id"),
            ),
        })

    @app.route("/simulation", methods=["GET", "POST"])
    def simulation_demo():
        try:
            pinned = services.models.resolve(g.repo)
        except ModelDeliveryError as error:
            schema = {"available": False, "message": str(error), "fields": [],
                      "deployment": None}
            return render_template("simulation.html", schema=schema, form_data={}, result=None)
        deployment = deployment_summary(g.repo, pinned)
        schema = schema_for_artifact(pinned.artifact, deployment)
        form_data = {field["name"]: field.get("default", "") for field in schema["fields"]}
        result = None
        if request.method == "POST":
            submitted = request.form.to_dict()
            submitted.pop("_csrf_token", None)
            form_data.update(submitted)
            try:
                result = manual_prediction(pinned, deployment, submitted)
            except SimulationServiceError as error:
                flash(str(error), "danger")
        return render_template("simulation.html", schema=schema, form_data=form_data,
                               result=result)

    @app.post("/predict")
    def predict_api():
        pinned = services.models.resolve(g.repo)
        deployment = deployment_summary(g.repo, pinned)
        return jsonify({"status": "success",
                        **manual_prediction(pinned, deployment, g.json_payload)})

    @app.get("/api/events/<event_uuid>")
    def event_status(event_uuid):
        try:
            event_uuid = str(UUID(event_uuid))
        except ValueError:
            return json_error("Unknown event for this account.", 404)
        state = services.outbox.statuses(_owner(g.identity), [event_uuid]).get(event_uuid)
        if state is None:
            return json_error("Unknown event for this account.", 404)
        return jsonify({"status": "success", "event_uuid": event_uuid, **state,
                        "synced": state["persistence"] == "synced"})

    def scope_node(scope):
        """The node argument of the 0.8 cloud functions for a node_scope choice (None = all)."""
        if scope["value"] == "all":
            return None
        return UUID(scope["value"]) if scope["value"] else services.node_id

    def alert_row(row, scope, names, cloud, supported):
        """One alert for the list view: computer, direction, this PC's name for the other side,
        and its guide with a Block button where Block may act (release 0.8)."""
        local = str(services.node_id)
        writable = row["node_id"] == local
        way = row.get("direction")
        remote = remote_address(way, row.get("source_ip"), row.get("destination_ip"))
        entry = names.get(remote) if remote and writable else None
        live = (row.get("dataset_source") == "live_capture") if "dataset_source" in row else None
        # Block acts on this installation's own live alerts only, and refuses some addresses
        # (this PC, the router, DNS servers, the cloud): the guide then offers no Block at all.
        refusal = (services.firewall.refusal(remote, live=True, cloud=cloud)
                   if remote and writable and supported and live else None)
        advice = guide(row.get("attack_type"), row.get("attack_type_guess_1"),
                       row.get("attack_type_guess_2"), row.get("source_ip"),
                       row.get("destination_ip"), cloud=cloud, direction=way, live=live,
                       book_entry=entry,
                       blockable=bool(remote and writable and supported and refusal is None),
                       p1=row.get("attack_type_p1"), p2=row.get("attack_type_p2"))
        advice["block"] = bool(remote and advice["command"])
        advice["refusal"] = refusal
        return {
            **row, "computer": scope["names"].get(row["node_id"]),
            "received_at": _utc_text(row.get("created_at")),
            "upload_delay": _upload_delay(row.get("detected_at"), row.get("created_at")),
            "writable": writable, "remote": remote, "place": place(remote) if remote else None,
            "name": (entry or {}).get("name"), "trusted": bool((entry or {}).get("trusted")),
            "guide": advice,
        }

    def incident_row(row, scope, names, cloud):
        local = str(services.node_id)
        writable = row["node_id"] == local
        entry = names.get(row["address"]) if writable else None
        refusal = (services.firewall.refusal(row["address"], live=bool(row.get("live")),
                                             cloud=cloud) if writable else None)
        return {
            **row, "computer": scope["names"].get(row["node_id"]), "writable": writable,
            "place": place(row["address"]), "name": (entry or {}).get("name"),
            "trusted": bool((entry or {}).get("trusted")),
            "scan": (row.get("port_count") or 0) >= SCAN_PORTS,
            "block": writable and refusal is None, "refusal": refusal,
            "alerts_url": url_for(
                "alert_history", view="list", direction=row["direction"], address=row["address"],
                node=None if writable else row["node_id"], date_from=row["first_at"][:10],
                date_to=row["last_at"][:10]),
        }

    @app.get("/alerts")
    def alert_history():
        offset = _offset()
        alert_status = request.args.get("alert_status", "").strip()[:40]
        if alert_status not in ALERT_STATUSES:
            alert_status = ""
        attack_type = request.args.get("attack_type", "").strip()[:40]
        if attack_type not in TYPE_FILTERS:
            attack_type = ""
        dates = {key: request.args.get(key, "").strip() for key in ("date_from", "date_to")}
        between = _date_bounds(dates)
        repo = g.repo
        scope = node_scope(repo)
        # Release 0.8: Incoming first, grouped by address; both need the cloud's 0.8 update.
        supported = directions_supported(repo)
        view = request.args.get("view", "grouped")
        view = view if view in ALERT_VIEWS else "grouped"
        direction = request.args.get("direction", "incoming")
        direction = direction if direction in DIRECTION_TABS else "incoming"
        parsed = parse_address(request.args.get("address", "").strip() or None)
        address = str(parsed) if parsed is not None else ""
        if not supported:
            view, direction = "list", "all"
        # Release 0.7: each alert's response guide; the cloud's own addresses never get a
        # block command, and while they are unknown no command is offered.
        cloud = cloud_addresses(cfg.supabase_url)
        names = services.address_book.all()
        alerts, incidents, next_offset = [], [], None
        type_status = {key: value for key, value in (("alert_status", alert_status),
                                                     ("attack_type", attack_type)) if value}
        # Alerts recorded before 0.8, and manual predictions, have no direction: the Incoming and
        # Outgoing tabs never show them, so the page says when some exist instead of hiding them.
        undirected = supported and direction != "all" and not address and bool(
            repo.list_records("alert_detail", page_size=1, filters={**type_status,
                                                                    "direction": None},
                              between=between, **scope["query"]).rows)
        chatter, split = None, False
        if view == "grouped" and not address:
            query = (scope_node(scope), between[0] if between else None,
                     between[1] if between else None, alert_status or None, attack_type or None,
                     None if direction == "all" else direction)
            # Release 0.10: with the cloud's update, chatter is left out of the incidents and
            # folded into one group on the first page; without it, the page is as 0.9 showed it.
            split = chatter_supported(repo)
            rows = repo.alert_incidents(*query, PAGE_SIZE + 1, offset,
                                        chatter=False if split else None)
            next_offset = offset + PAGE_SIZE if len(rows) > PAGE_SIZE else None
            incidents = [incident_row(row, scope, names, cloud) for row in rows[:PAGE_SIZE]]
            if split and not offset:
                folded = repo.alert_incidents(*query, CHATTER_GROUPS, 0, chatter=True)
                if folded:
                    chatter = {
                        "incidents": [incident_row(row, scope, names, cloud) for row in folded],
                        "alerts": sum(row["alerts"] for row in folded),
                        "addresses": len({(row["node_id"], row["address"]) for row in folded}),
                        "more": len(folded) >= CHATTER_GROUPS,
                    }
        else:
            view = "list"
            filters = dict(type_status)
            if supported and direction != "all":
                filters["direction"] = direction
            page = repo.list_records(
                "alert_detail", offset=offset, page_size=PAGE_SIZE, descending=True,
                filters=filters or None, between=between, address=address or None,
                **scope["query"])
            next_offset = page.next_offset
            # Changes stay local (6B.1): a review goes to this installation's own alerts only, so
            # another computer's alerts are view only here, even for a member of that computer.
            alerts = [alert_row(row, scope, names, cloud, supported) for row in page.rows]
        return render_template(
            "alerts.html", alerts=alerts, incidents=incidents, chatter=chatter,
            chatter_split=split, next_offset=next_offset, offset=offset, page_size=PAGE_SIZE,
            alert_status=alert_status, report_request_id=str(uuid4()),
            node_id=str(services.node_id),
            alert_statuses=ALERT_STATUSES, scope=scope, dates=dates, attack_type=attack_type,
            attack_type_options=TYPE_FILTERS, view=view, direction=direction, address=address,
            directions_supported=supported, scan_ports=SCAN_PORTS, undirected=undirected,
        )

    @app.post("/alerts/incident")
    def update_incident():
        """Review every alert of one incident at once (release 0.8)."""
        form = request.form
        back = url_for("alert_history", **_list_view(form))
        alert_status = form.get("alert_status", "")
        if alert_status not in ALERT_STATUSES:
            flash("Choose Open, Acknowledged, or Resolved.", "danger")
            return redirect(back)
        address = parse_address(form.get("incident_address"))
        # Release 0.10: a page that split chatter off says which side a review is for, so
        # "Resolve all" on an incident leaves that address's folded chatter as it is. A form
        # without the field (0.9's page) reviews every alert, as that page showed them.
        chatter = {"1": True, "0": False}.get(form.get("incident_chatter", ""))
        try:
            changed = g.repo.set_incident_status(
                str(address) if address is not None else "", form.get("incident_direction", ""),
                form.get("first", ""), form.get("last", ""), alert_status, chatter=chatter)
        except RepositoryError as error:
            if error.category not in ("validation", "not_found", "permission"):
                raise
            flash("That incident is unavailable on this installation.", "warning")
            return redirect(back)
        audit(services.outbox, g.repo.context, "Alerts", "incident_status_changed", "Success",
              f"{changed} alerts from {address} ({form.get('first')} to {form.get('last')} UTC) "
              f"marked {alert_status}.")
        flash(f"{changed} alert{'' if changed == 1 else 's'} from {address} marked "
              f"{alert_status}.", "success")
        return redirect(back)

    # -- release 0.8: addresses, names and Block (spec 2026-11-30 sections 5 and 7) ------------

    def address_row(row, scope, names):
        writable = row["node_id"] == str(services.node_id)
        entry = names.get(row["address"]) if writable else None
        return {**row, "computer": scope["names"].get(row["node_id"]), "writable": writable,
                "place": place(row["address"]), "name": (entry or {}).get("name"),
                "trusted": bool((entry or {}).get("trusted"))}

    def address_or_404(address):
        parsed = parse_address(address)
        if parsed is None:
            abort(404)
        return str(parsed)

    @app.get("/addresses")
    def addresses():
        repo = g.repo
        scope = node_scope(repo)
        period = request.args.get("period", "7")
        period = period if period in ADDRESS_PERIODS else "7"
        order = request.args.get("order", "attacks")
        order = order if order in ("attacks", "recent") else "attacks"
        offset = _offset()
        supported = directions_supported(repo)
        rows, next_offset = [], None
        if supported:
            since = (datetime.now(timezone.utc) - timedelta(days=ADDRESS_PERIODS[period])
                     ).strftime("%Y-%m-%d %H:%M:%S")
            found = repo.address_summary(scope_node(scope), since, None, order, PAGE_SIZE + 1,
                                         offset)
            next_offset = offset + PAGE_SIZE if len(found) > PAGE_SIZE else None
            names = services.address_book.all()
            rows = [address_row(row, scope, names) for row in found[:PAGE_SIZE]]
        blocked = {rule["address"] for rule in services.firewall.blocked()} if rows else set()
        return render_template(
            "addresses.html", rows=rows, scope=scope, period=period, order=order, offset=offset,
            next_offset=next_offset, page_size=PAGE_SIZE, supported=supported, blocked=blocked,
            periods=ADDRESS_PERIODS, scan_ports=SCAN_PORTS)

    @app.get("/addresses/<address>")
    def address_detail(address):
        text = address_or_404(address)
        repo = g.repo
        scope = node_scope(repo)
        supported = directions_supported(repo)
        names = services.address_book.all()
        summary = ([address_row(row, scope, names) for row in repo.address_summary(
            scope_node(scope), None, text, "attacks", 100, 0)] if supported else [])
        cloud = cloud_addresses(cfg.supabase_url)
        alerts = [alert_row(row, scope, names, cloud, supported) for row in repo.list_records(
            "alert_detail", page_size=PAGE_SIZE, descending=True, address=text,
            **scope["query"]).rows]
        local = next((row for row in summary if row["writable"]), None)
        rules = services.firewall.blocked()
        return render_template(
            "address.html", address=text, place=place(text), summary=summary, local=local,
            entry=names.get(text) or {}, alerts=alerts, scope=scope, supported=supported,
            blocked=any(rule["address"] == text for rule in rules),
            refusal=services.firewall.refusal(text, live=bool(local and local["live"]),
                                              cloud=cloud),
            firewall_available=services.firewall.available, scan_ports=SCAN_PORTS,
            name_length=NAME_LENGTH)

    @app.post("/addresses/<address>/name")
    def name_address(address):
        text = address_or_404(address)
        try:
            entry = services.address_book.set(text, request.form.get("name", ""),
                                              request.form.get("trusted") == "on")
        except ValueError as error:
            flash(str(error), "danger")
            return redirect(url_for("address_detail", address=text))
        if entry is None:
            message = f"The name for {text} was removed."
        else:
            message = (f"{text} is now called {entry['name'] or 'nothing'}"
                       + (" and marked trusted." if entry["trusted"] else "."))
        audit(services.outbox, g.repo.context, "Addresses", "address_named", "Success", message)
        flash(message, "success")
        return redirect(url_for("address_detail", address=text))

    def seen_live(text):
        """Whether this installation saw the address in live capture (the cloud says so)."""
        if not directions_supported(g.repo):
            return False
        rows = g.repo.address_summary(services.node_id, None, text, "attacks", 1, 0)
        return bool(rows and rows[0].get("live"))

    def back_from(form, fallback):
        target = form.get("next") or ""
        return _safe_next_url(target) if target else url_for(fallback)

    @app.get("/blocked")
    def blocked():
        names = services.address_book.all()
        rules = [{**rule, "name": (names.get(rule["address"]) or {}).get("name")}
                 for rule in services.firewall.blocked()]
        return render_template("blocked.html", rules=rules,
                               available=services.firewall.available)

    @app.post("/blocked")
    def block_address():
        back = back_from(request.form, "blocked")
        parsed = parse_address(request.form.get("address"))
        if parsed is None:
            flash("That is not an IP address.", "danger")
            return redirect(back)
        text = str(parsed)
        live = seen_live(text)
        cloud = cloud_addresses(cfg.supabase_url)
        reason = services.firewall.refusal(text, live=live, cloud=cloud)
        if reason:
            audit(services.outbox, g.repo.context, "Firewall", "block_refused", "Failure",
                  f"{text} was not blocked: {reason}")
            flash(f"AlgoGuard did not block {text}. {reason}", "warning")
            return redirect(back)
        outcome = services.firewall.block(text, by=g.identity.username, live=live, cloud=cloud)
        audit(services.outbox, g.repo.context, "Firewall", f"block_{outcome}",
              "Success" if outcome == "done" else "Failure",
              f"Block {text} on this PC: {BLOCK_OUTCOMES[outcome]}")
        flash(f"{text}: {BLOCK_OUTCOMES[outcome]}", "success" if outcome == "done" else "warning")
        return redirect(back)

    @app.post("/blocked/remove")
    def unblock_address():
        back = back_from(request.form, "blocked")
        parsed = parse_address(request.form.get("address"))
        if parsed is None:
            flash("That is not an IP address.", "danger")
            return redirect(back)
        text = str(parsed)
        outcome = services.firewall.unblock(text)
        audit(services.outbox, g.repo.context, "Firewall", f"unblock_{outcome}",
              "Success" if outcome == "done" else "Failure",
              f"Unblock {text} on this PC: {UNBLOCK_OUTCOMES[outcome]}")
        flash(f"{text}: {UNBLOCK_OUTCOMES[outcome]}",
              "success" if outcome == "done" else "warning")
        return redirect(back)

    @app.post("/alerts/<int:alert_id>/status")
    def update_alert(alert_id):
        alert_status = request.form.get("alert_status", "")
        status_filter = request.form.get("filter")
        # Return to the same page and filter the reviewer was looking at.
        back = url_for(
            "alert_history",
            offset=min(max(0, request.form.get("offset", 0, type=int)), MAX_OFFSET),
            alert_status=status_filter if status_filter in ALERT_STATUSES else None,
            **_list_view(request.form),
        )
        if alert_status not in ALERT_STATUSES:
            flash("Choose Open, Acknowledged, or Resolved.", "danger")
            return redirect(back)
        try:
            # Row-level security limits the update to alerts on nodes this account may write.
            g.repo.update_record("alert", alert_id, {"alert_status": alert_status})
        except RepositoryError as error:
            if error.category not in ("not_found", "validation"):
                raise
            flash(f"Alert #{alert_id} is unavailable on this installation.", "warning")
            return redirect(back)
        audit(services.outbox, g.repo.context, "Alerts", "alert_status_changed", "Success",
              f"Alert {alert_id} marked {alert_status}.")
        flash(f"Alert #{alert_id} marked {alert_status}.", "success")
        return redirect(back)

    @app.get("/logs")
    def system_logs():
        filters = {
            key: request.args.get(key, "").strip()
            for key in ("date_from", "date_to", "module", "status", "model", "run_id", "search")
        }
        page_number = min(max(1, request.args.get("page", 1, type=int)),
                          MAX_OFFSET // LOG_PAGE_SIZE)
        equal = {}
        for key, column in (("module", "module"), ("status", "status"), ("model", "model_name")):
            if filters[key]:
                equal[column] = filters[key][:200]
        if filters["run_id"]:
            if filters["run_id"].isdigit() and 0 < int(filters["run_id"]) < 2**63:
                equal["run_id"] = int(filters["run_id"])
            else:
                flash("Run ID must be a positive whole number.", "warning")
                filters["run_id"] = ""
        bounds = []
        for key, suffix in (("date_from", "00:00:00"), ("date_to", "23:59:59")):
            value = filters[key]
            try:
                bounds.append(f"{datetime.strptime(value, '%Y-%m-%d'):%Y-%m-%d} {suffix}"
                              if value else None)
            except ValueError:
                flash("Dates must use the YYYY-MM-DD format.", "warning")
                filters[key] = ""
                bounds.append(None)
        search = filters["search"][:100] or None
        repo = g.repo
        scope = node_scope(repo)
        results = _parallel({
            "page": lambda: repo.list_records(
                "system_log", page_size=LOG_PAGE_SIZE,
                offset=(page_number - 1) * LOG_PAGE_SIZE, filters=equal or None,
                descending=True, between=tuple(bounds) if any(bounds) else None, search=search,
                **scope["query"],
            ),
            "options": repo.log_filter_options,
        })
        _raise_first(results, ("page",))
        options = results["options"]
        if isinstance(options, Exception):
            if isinstance(options, RepositoryError) and options.category == "authentication":
                raise options
            options = {"modules": [], "statuses": [], "models": []}
        page = results["page"]
        names = profile_names(g.repo, [row.get("profile_id") for row in page.rows])
        items = [
            {**row, "admin_username": names.get(row.get("profile_id")),
             "computer": scope["names"].get(row.get("node_id")),
             "received_at": _utc_text(row.get("created_at")),
             "upload_delay": _upload_delay(row.get("timestamp"), row.get("created_at"))}
            for row in page.rows
        ]
        return render_template(
            "logs.html",
            logs={"items": items, "total": None, "page": page_number, "pages": None,
                  "has_next": page.next_offset is not None},
            filters=filters,
            filter_options=options,
            scope=scope,
        )

    @app.route("/reports", methods=["GET", "POST"])
    def reports():
        if request.method == "POST":
            raw = request.form.getlist("alert_id") or request.form.get("alert_ids", "").split(",")
            try:
                ids = sorted({int(value) for value in raw if str(value).strip()})
            except ValueError:
                ids = []
            if not ids:
                flash("Select at least one alert for the report.", "warning")
                return redirect(url_for("alert_history"))
            if len(ids) > 250:
                flash("A report can include at most 250 alerts.", "warning")
                return redirect(url_for("alert_history"))
            try:
                report_id, replayed = g.repo.create_report(_form_uuid(), ids)
            except RepositoryError as error:
                if error.category not in ("validation", "conflict"):
                    raise
                flash("Some selected alerts are unavailable for a report on this installation. "
                      "Reload the Alerts page and try again.", "warning")
                return redirect(url_for("alert_history"))
            if not replayed:
                audit(services.outbox, g.repo.context, "Reports", "report_created", "Success",
                      f"Report {report_id} created with {len(ids)} alert(s) of evidence.")
            flash("This report was already saved." if replayed
                  else "Report saved together with its alert evidence.", "success")
            return redirect(url_for("report_detail", report_id=report_id))
        offset = _offset()
        scope = node_scope(g.repo)
        page = g.repo.list_records("report", offset=offset, page_size=PAGE_SIZE, descending=True,
                                   **scope["query"])
        return render_template(
            "reports.html", reports=page.rows, next_offset=page.next_offset, offset=offset,
            usernames=profile_names(g.repo, [row.get("owner_profile_id") for row in page.rows]),
            scope=scope,
        )

    def report_evidence(report_id):
        rows = g.repo.list_records("report", filters={"report_id": report_id},
                                   all_visible_nodes=True).rows
        if not rows:
            raise RepositoryError("not_found")
        alert_ids, offset = [], 0
        while offset is not None and len(alert_ids) < 250:
            links = g.repo.list_records("report_alert", filters={"report_id": report_id},
                                        page_size=100, offset=offset, all_visible_nodes=True)
            alert_ids += [row["alert_id"] for row in links.rows]
            offset = links.next_offset
        alerts = []
        for start in range(0, len(alert_ids), 100):
            alerts += g.repo.list_records(
                "alert_detail", filters={"alert_id": alert_ids[start:start + 100]},
                page_size=100, all_visible_nodes=True,
            ).rows
        return rows[0], alerts

    @app.get("/reports/<int:report_id>")
    def report_detail(report_id):
        report, alerts = report_evidence(report_id)
        # Release 0.7: attacks by type, and what to do once per type (no block commands in a
        # report: it is read away from the flows).
        counts = {}
        for alert in alerts:
            counts[alert.get("attack_type")] = counts.get(alert.get("attack_type"), 0) + 1
        type_counts = sorted(counts.items(), key=lambda item: (-item[1], item[0] or "~"))
        type_guides = [guide(name, cloud=None) for name in sorted(
            counts, key=lambda name: (LEVEL_OF.get(name, 2), name or "~"))]
        return render_template("report_detail.html", report=report, alerts=alerts,
                               type_counts=type_counts, type_guides=type_guides)

    @app.get("/api/reports/<int:report_id>")
    def report_json(report_id):
        report, alerts = report_evidence(report_id)
        return jsonify({"status": "success", "report": report, "alerts": alerts})

    @app.get("/outbox/export")
    def outbox_export():
        owner = _owner(g.identity)
        body = {
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "node_id": str(services.node_id),
            "user_id": str(g.identity.user_id),
            "profile_id": g.identity.profile_id,
            "note": "Records not yet committed in the cloud; synced records are excluded.",
            "events": services.outbox.export_pending(owner),
            "summaries": services.outbox.export_summaries(owner),
        }
        return app.response_class(
            json.dumps(body, indent=2), mimetype="application/json",
            headers={"Content-Disposition": 'attachment; filename="algoguard-pending.json"'},
        )

    @app.post("/sync/retry")
    def sync_retry():
        owner = str(g.identity.user_id)
        with services.sync.lock:
            services.sync.blocked.pop(owner, None)
            services.sync.retry.pop(owner, None)
            services.sync.last_authorization.pop(owner, None)
        services.sync.register(g.identity)
        flash("Uploads will be retried with your current access.", "success")
        return redirect(url_for("dashboard"))

    @app.route("/nodes", methods=["GET", "POST"])
    def nodes():
        administrator = "administrator" in services.auth.current_roles(g.identity)
        if request.method == "POST":
            if not administrator:
                raise RepositoryError("permission")
            status = request.form.get("status", "")
            if request.form.get("action") != "membership" or status not in ("approved", "revoked"):
                raise RepositoryError("validation")
            try:
                command = {
                    "action": "membership",
                    "node_id": str(UUID(request.form.get("node_id", ""))),
                    "profile_id": int(request.form.get("profile_id", "")),
                    "status": status,
                    "is_default": status == "approved"
                    and request.form.get("is_default") == "true",
                }
            except ValueError:
                raise RepositoryError("validation") from None
            g.repo.administer(_form_uuid(), command)
            audit(services.outbox, g.repo.context, "Admin Management", "membership_updated",
                  "Success", f"Membership of profile {command['profile_id']} on node "
                  f"{command['node_id']} set to {status}.")
            flash("Membership updated.", "success")
            return redirect(url_for("nodes"))
        repo = g.repo
        results = _parallel({
            "approved": repo.node_access,
            "memberships": lambda: repo.list_records(
                "node_membership", page_size=100, descending=True, all_visible_nodes=True).rows,
            "nodes": lambda: repo.list_records("node", page_size=100,
                                               all_visible_nodes=True).rows,
        })
        _raise_first(results, ("memberships", "nodes"))
        approved = results["approved"]
        known = {row["node_id"]: row for row in results["nodes"]}
        names = profile_names(repo, [row.get("profile_id") for row in results["memberships"]])
        memberships = [
            {
                **row,
                "username": names.get(row.get("profile_id")),
                "display_name": known.get(row["node_id"], {}).get("display_name"),
                "hostname_hint": known.get(row["node_id"], {}).get("hostname_hint"),
                "approve_request_id": str(uuid4()),
                "revoke_request_id": str(uuid4()),
            }
            for row in results["memberships"]
        ]
        return render_template(
            "nodes.html",
            node_id=str(services.node_id),
            node_approved=None if isinstance(approved, Exception) else bool(approved),
            administrator=administrator,
            pending=[row for row in memberships if row["status"] == "pending"],
            memberships=memberships,
        )

    @app.get("/computers")
    def computers():
        """Node health for administrators: what each installation last reported, and when."""
        if "administrator" not in services.auth.current_roles(g.identity):
            flash("Only Administrator accounts can view computer health.", "danger")
            return redirect(url_for("dashboard"))
        repo = g.repo
        results = _parallel({
            "nodes": lambda: repo.list_records("node", page_size=100,
                                               all_visible_nodes=True).rows,
            "health": lambda: repo.list_records("node_health", page_size=100,
                                                all_visible_nodes=True).rows,
        })
        _raise_first(results, ("nodes",))
        health = results["health"]
        if isinstance(health, Exception):
            if isinstance(health, RepositoryError) and health.category == "authentication":
                raise health
            health = []  # a database without the 6B.2 migration has no health reports yet
        reports = {row["node_id"]: row for row in health}
        now = datetime.now(timezone.utc)
        rows = []
        for node in results["nodes"]:
            report = reports.get(node["node_id"])
            received = _parse_time(report["received_at"]) if report else None
            age = (now - received).total_seconds() if received else None
            rows.append({**node, "report": report, "age_seconds": age,
                         "stale": age is None or age > STALE_AFTER_SECONDS,
                         "this_node": node["node_id"] == str(services.node_id)})
        rows.sort(key=lambda row: (row["status"] != "approved", row["display_name"].lower()))
        return render_template("computers.html", computers=rows,
                               stale_after_minutes=STALE_AFTER_SECONDS // 60)

    @app.route("/retention", methods=["GET", "POST"])
    def retention():
        """Audited cleanup for administrators: preview first, then bounded batches (6B.3)."""
        if "administrator" not in services.auth.current_roles(g.identity):
            flash("Only Administrator accounts can manage data retention.", "danger")
            return redirect(url_for("dashboard"))
        repo = g.repo
        if request.method == "POST":
            request_id = _form_uuid()
            removed, batches, more = {}, 0, True
            # Batch ids derive from the form's id, so a repeated submit replays, never repeats.
            while more and batches < RETENTION_MAX_BATCHES:
                result = repo.retention_apply(uuid5(request_id, str(batches)), RETENTION_BATCH,
                                              OPERATIONAL_DAYS, REPORT_DAYS)
                batches += 1
                more = bool(result.get("more"))
                for key, value in (result.get("removed") or {}).items():
                    removed[key] = removed.get(key, 0) + int(value)
            flash(f"Removed {removed.get('flows', 0):,} flows ({removed.get('alerts', 0):,} "
                  f"alerts), {removed.get('logs', 0):,} log entries, "
                  f"{removed.get('reports', 0):,} reports and "
                  f"{removed.get('closed_sessions', 0):,} closed capture sessions in {batches} "
                  f"batch{'' if batches == 1 else 'es'}"
                  + (". More remain: run the cleanup again." if more else "."),
                  "warning" if more else "success")
            return redirect(url_for("retention"))
        results = _parallel({
            "preview": lambda: repo.retention_preview(OPERATIONAL_DAYS, REPORT_DAYS),
            "history": lambda: repo.list_records(
                "system_log", page_size=10, descending=True, all_visible_nodes=True,
                filters={"module": "Retention"}).rows,
            "nodes": lambda: repo.list_records("node", page_size=100,
                                               all_visible_nodes=True).rows,
        })
        _raise_first(results, ("preview",))
        preview = results["preview"]
        history = [] if isinstance(results["history"], Exception) else results["history"]
        names = ({} if isinstance(results["nodes"], Exception)
                 else {row["node_id"]: row["display_name"] for row in results["nodes"]})
        database = int(preview["capacity"]["database_bytes"])
        return render_template(
            "retention.html", preview=preview, history=history, node_names=names,
            operational_days=OPERATIONAL_DAYS, report_days=REPORT_DAYS,
            database_share=database / DATABASE_LIMIT_BYTES,
            database_limit_mb=DATABASE_LIMIT_BYTES // (1024 * 1024),
            request_id=str(uuid4()), batch=RETENTION_BATCH, max_batches=RETENTION_MAX_BATCHES,
        )

    @app.route("/admins", methods=["GET", "POST"])
    def manage_admins():
        if "administrator" not in services.auth.current_roles(g.identity):
            flash("Only Administrator accounts can manage accounts.", "danger")
            return redirect(url_for("dashboard"))
        form_data = {"email": "", "username": "", "role": "analyst"}
        if request.method == "POST":
            action = request.form.get("action")
            if action == "create_account":
                form_data.update(
                    email=request.form.get("email", "").strip()[:254],
                    username=request.form.get("username", "").strip()[:80],
                    role=request.form.get("role", "analyst"),
                )
                password = request.form.get("password", "")
                if form_data["role"] not in ("analyst", "administrator"):
                    flash("Choose Analyst or Administrator.", "danger")
                elif password != request.form.get("confirm_password", ""):
                    flash("Passwords do not match.", "danger")
                elif not password_is_strong(password):
                    flash(PASSWORD_RULE_TEXT, "danger")
                else:
                    try:
                        g.repo.administer(_form_uuid(), {"action": "create_account",
                                                         **form_data, "password": password})
                    except RepositoryError as error:
                        if error.category == "validation":
                            flash("Check the email address and display name.", "danger")
                        elif error.category == "conflict":
                            flash("An account with this email or display name already exists.",
                                  "danger")
                        else:
                            raise
                    else:
                        audit(services.outbox, g.repo.context, "Admin Management",
                              "account_created", "Success",
                              f"Created {form_data['role']} account {form_data['username']}.")
                        flash("Account created. Approve its installation on the Nodes page "
                              "after the user's first sign-in.", "success")
                        return redirect(url_for("manage_admins"))
            elif action in ("role", "account_status"):
                try:
                    profile_id = int(request.form.get("profile_id", ""))
                except ValueError:
                    raise RepositoryError("validation") from None
                if profile_id == g.identity.profile_id:
                    flash("You cannot change your own role or account status.", "danger")
                    return redirect(url_for("manage_admins"))
                command = {"action": action, "profile_id": profile_id}
                if action == "role":
                    role = request.form.get("role", "")
                    if role not in ("analyst", "administrator"):
                        raise RepositoryError("validation")
                    command["role"] = role
                else:
                    command["is_active"] = request.form.get("is_active") == "true"
                g.repo.administer(_form_uuid(), command)
                audit(services.outbox, g.repo.context, "Admin Management", f"{action}_changed",
                      "Success", f"Changed {action.replace('_', ' ')} of profile {profile_id}.")
                flash("Account updated.", "success")
                return redirect(url_for("manage_admins"))
            else:
                raise RepositoryError("validation")
        offset = _offset()
        page = g.repo.list_records("profile", offset=offset, page_size=PAGE_SIZE)
        ids = [row["profile_id"] for row in page.rows]
        roles = {}
        if ids:
            for row in g.repo.list_records("user_role", filters={"profile_id": ids},
                                           page_size=100).rows:
                roles.setdefault(row["profile_id"], []).append(row["role"])
        accounts = [
            {**row, "username": row.get("legacy_username") or row["username"],
             "roles": sorted(roles.get(row["profile_id"], [])),
             "role_request_id": str(uuid4()), "status_request_id": str(uuid4())}
            for row in page.rows
        ]
        return render_template(
            "accounts.html", accounts=accounts, form_data=form_data, request_id=str(uuid4()),
            current_profile_id=g.identity.profile_id, offset=offset,
            next_offset=page.next_offset,
        )

    return app
