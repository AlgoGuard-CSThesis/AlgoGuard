"""An in-process fake of the Supabase surfaces the Stage 5D cloud app uses.

Offline tests only. It speaks real HTTP to the real CloudAuth, CloudRepository,
ModelCache, outbox, and upload worker, and signs real ES256 access tokens that
token_verification checks against a published JWKS. Row visibility follows a
simplified version of the 5B policies (approved memberships; Administrators
read every node). It is NOT evidence about PostgreSQL, RLS, PostgREST, Storage,
or the Edge Function: the integration lane (``pytest -m integration`` against
``supabase start``) remains the acceptance test for those.
"""

from __future__ import annotations

import hashlib
import http.server
import itertools
import json
import re
import secrets
import threading
import time
import urllib.parse
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm

TABLES = (
    "profile", "user_role", "node", "node_membership", "capture_session", "network_traffic",
    "prediction", "alert", "report", "report_alert", "system_log", "ingest_event",
    "model_manifest", "model_summary", "deployment_summary", "training_summary", "node_health",
)
KEYS = {
    "profile": "profile_id", "node_membership": "membership_id", "capture_session": "capture_id",
    "network_traffic": "traffic_id", "prediction": "prediction_id", "alert": "alert_id",
    "report": "report_id", "system_log": "log_id", "model_manifest": "manifest_id",
}
NODE_SCOPED = {
    "capture_session", "network_traffic", "prediction", "alert", "report", "report_alert",
    "system_log", "ingest_event", "alert_detail", "node_health",
}
SCORE_KEYS = ("attack_probability", "attack_score_band", "score_band_policy")
TYPE_KEYS = ("attack_type", "attack_type_guess_1", "attack_type_p1", "attack_type_guess_2",
             "attack_type_p2", "attack_type_policy")
TYPE_NAMES = {"Analysis", "Backdoor", "DoS", "Exploits", "Fuzzers", "Generic",
              "Reconnaissance", "Shellcode", "Worms"}
PREDICTION_KEYS = {"predicted_label", "confidence_score", "latency_ms", "model_name",
                   "input_payload", *SCORE_KEYS, *TYPE_KEYS}
TRAFFIC_KEYS = {"source_ip", "destination_ip", "source_port", "destination_port", "protocol",
                "packet_size", "flags", "dataset_source", "feature_payload"}
# Release 0.8 (20261130010000): each flow's direction, and the alert view's new columns.
DIRECTIONS = ("incoming", "outgoing", "passing")
DETAIL_TRAFFIC_KEYS = ("direction", "source_port", "destination_port", "protocol",
                       "dataset_source")
INCIDENT_GAP = timedelta(minutes=10)
_STAMP = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")


def _remote(traffic):
    """The other side of a flow seen from its computer, as the migration's functions say."""
    if traffic.get("direction") == "incoming":
        return traffic.get("source_ip")
    if traffic.get("direction") == "outgoing":
        return traffic.get("destination_ip")
    return None


def _is_chatter(alert):
    """The release 0.10 marker the migration reads: severity Low and the chatter description."""
    return (alert.get("severity_level") == "Low"
            and str(alert.get("description") or "").startswith("Home network chatter:"))


def _first_twenty(values):
    return sorted(values)[:20]


def _guesses_valid(guess_1, p1, guess_2, p2):
    numbers = all(isinstance(value, (int, float)) and not isinstance(value, bool)
                  for value in (p1, p2))
    return (guess_1 in TYPE_NAMES and guess_2 in TYPE_NAMES and guess_1 != guess_2 and numbers
            and 0 <= p2 <= p1 <= 1)


def _type_matches_policy(prediction, port_scan=True):
    """The database's check (20261127010000; with ``port_scan``, as 20261206010000 relaxes it):
    no type, a complete v1 type on an Attack, or the port-scan check's Reconnaissance on an
    Attack with the type model's two guesses complete or all empty."""
    values = [prediction.get(key) for key in TYPE_KEYS]
    if all(value is None for value in values):
        return True
    shown, guess_1, p1, guess_2, p2, policy = values
    if prediction.get("predicted_label") != "Attack":
        return False
    if policy == "attack-types-v1":
        return (None not in values and _guesses_valid(guess_1, p1, guess_2, p2)
                and shown in (guess_1, "Unclear"))
    if port_scan and policy == "port-scan-v1" and shown == "Reconnaissance":
        guesses = (guess_1, p1, guess_2, p2)
        return (all(value is None for value in guesses)
                or (None not in guesses and _guesses_valid(*guesses)))
    return False


def _score_matches_policy(prediction):
    """The database's check: no score at all, or a v1 band that matches its probability."""
    probability, band, policy = (prediction.get(key) for key in SCORE_KEYS)
    if probability is None and band is None and policy is None:
        return True
    if (policy != "attack-score-bands-v1" or not isinstance(probability, (int, float))
            or not 0 <= probability <= 1):
        return False
    expected = ("Very high" if probability >= 0.9 else "High" if probability >= 0.7
                else "Medium" if probability >= 0.5 else "Low")
    return band == expected


class Refusal(Exception):
    def __init__(self, status, message="refused"):
        self.status = status
        self.message = message


def _now_text():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _parse_time(text):
    moment = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _before(text, cutoff):
    return text is not None and _parse_time(text) < cutoff


def _split_top(text):
    """Split a PostgREST logic list on commas outside double quotes."""
    parts, current, quoted, escaped = [], "", False, False
    for character in text:
        if escaped:
            current += character
            escaped = False
        elif character == "\\" and quoted:
            current += character
            escaped = True
        elif character == '"':
            quoted = not quoted
            current += character
        elif character == "," and not quoted:
            parts.append(current)
            current = ""
        else:
            current += character
    if current:
        parts.append(current)
    return parts


def _unquote(value):
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return re.sub(r"\\(.)", r"\1", value[1:-1])
    return value


def _matches(row, column, operator, value):
    actual = row.get(column)
    if operator == "eq":
        if isinstance(actual, bool):
            return str(actual).lower() == value.lower()
        return actual is not None and str(actual) == value
    if operator == "in":
        options = {_unquote(item) for item in _split_top(value.strip("()"))}
        return actual is not None and str(actual) in options
    if operator == "is":
        if value != "null":
            raise Refusal(400, "unsupported operator")
        return actual is None
    if operator in ("gte", "lte"):
        if actual is None:
            return False
        return str(actual) >= value if operator == "gte" else str(actual) <= value
    if operator == "ilike":
        if actual is None:
            return False
        pattern = "^" + ".*".join(re.escape(part) for part in value.split("*")) + "$"
        return re.match(pattern, str(actual), re.I | re.S) is not None
    raise Refusal(400, "unsupported operator")


def _condition(item):
    column, operator, value = item.split(".", 2)
    return column, operator, _unquote(value)


class _Server(http.server.ThreadingHTTPServer):
    # The default backlog of 5 waiting connections made Windows reset connections when tests
    # send many requests at once on a slow CI runner (DEF-20); the real Supabase has no such limit.
    request_queue_size = 128


class FakeSupabase:
    publishable_key = "sb_publishable_fake"

    def __init__(self):
        self.signing_key = ec.generate_private_key(ec.SECP256R1())
        self.kid = "fake-es256"
        # Earlier signing keys that still verify after a rotation, until they are revoked (6C.1).
        self.previous_keys = {}
        self.lock = threading.RLock()
        self.tables = {name: [] for name in TABLES}
        self.counters = {name: itertools.count(1) for name in TABLES}
        self.users = {}
        self.refresh_tokens = {}
        self.admin_requests = {}
        self.retention_runs = {}
        self.objects = {}
        self.signed = {}
        self.faults = []
        self.offline = False
        # False imitates a database without the Stage 6A.3 migration.
        self.attack_scores = True
        # False imitates a database without the release 0.7 attack-type migration.
        self.attack_types = True
        # False imitates a database without the release 0.8 direction migration.
        self.directions = True
        # False imitates a database without the release 0.9 port-scan migration.
        self.port_scan = True
        # False imitates a database without the release 0.10 home-network chatter migration.
        self.home_chatter = True
        self.access_ttl = 3600
        self.calls = []
        self.logouts = []
        self.refresh_grants = 0
        self.server = _Server(("127.0.0.1", 0), self._handler())
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    # -- lifecycle -----------------------------------------------------------

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    # -- fixtures ------------------------------------------------------------

    def insert(self, table, values):
        with self.lock:
            row = dict(values)
            key = KEYS.get(table)
            if key and row.get(key) is None:
                row[key] = next(self.counters[table])
            row.setdefault("created_at", datetime.now(timezone.utc).isoformat())
            self.tables[table].append(row)
            return row

    def add_user(self, email, password, username, role="analyst", active=True):
        with self.lock:
            user_id = str(uuid.uuid4())
            profile = self.insert("profile", {
                "auth_user_id": user_id, "username": username, "email": email.lower(),
                "is_active": active, "legacy_admin_id": None,
            })
            self.insert("user_role", {"profile_id": profile["profile_id"], "role": role})
            self.users[email.lower()] = {"user_id": user_id, "password": password,
                                         "profile_id": profile["profile_id"]}
            return profile

    def add_historical_profile(self, username):
        return self.insert("profile", {"auth_user_id": None, "username": username,
                                       "email": None, "is_active": True})

    def approve(self, profile_id, node_id, *, default=True):
        with self.lock:
            node_id = str(node_id)
            node = self._node(node_id)
            if node is None:
                node = self.insert("node", {"node_id": node_id, "display_name": "fixture",
                                            "hostname_hint": None, "status": "approved"})
            node["status"] = "approved"
            membership = self._membership(profile_id, node_id)
            if membership is None:
                membership = self.insert("node_membership", {
                    "node_id": node_id, "profile_id": profile_id, "status": "approved",
                    "is_default": default, "requested_at": _now_text(), "decided_at": None,
                })
            membership.update(status="approved", decided_at=_now_text())
            return membership

    def revoke(self, profile_id, node_id):
        with self.lock:
            membership = self._membership(profile_id, str(node_id))
            assert membership is not None
            membership.update(status="revoked", is_default=False, decided_at=_now_text())

    def publish_model(self, content, compatibility):
        with self.lock:
            digest = hashlib.sha256(content).hexdigest()
            path = f"releases/{uuid.uuid4()}/{digest}.joblib"
            self.objects[path] = content
            for manifest in self.tables["model_manifest"]:
                if manifest["status"] == "active":
                    manifest["status"] = "superseded"
            run = self.insert("training_summary", {"run_id": len(self.tables["training_summary"])
                                                   + 1, "filename": "algoguard_big.csv"})
            model_id = len(self.tables["model_summary"]) + 7
            self.insert("model_summary", {
                "model_id": model_id, "run_id": run["run_id"], "model_name": "Stacking Ensemble",
                "model_type": "Stacking", "accuracy": 97.5, "precision_score": 96.0,
                "recall": 98.0, "f1_score": 97.0, "roc_auc": 99.0, "fpr": 2.0,
                "model_size": 1.5,
            })
            deployment_id = len(self.tables["deployment_summary"]) + 11
            self.insert("deployment_summary", {
                "deployment_id": deployment_id, "model_id": model_id, "run_id": run["run_id"],
                "deployed_at": _now_text(), "is_active": 1,
            })
            return self.insert("model_manifest", {
                **compatibility, "model_id": model_id, "deployment_id": deployment_id,
                "object_path": path, "object_sha256": digest, "object_bytes": len(content),
                "status": "active", "activated_at": datetime.now(timezone.utc).isoformat(),
            })

    def token_for(self, email, ttl=None):
        user = self.users[email.lower()]
        return self._mint(user["user_id"], email, ttl)

    def fail(self, method, prefix, *, status=None, drop=False, after=False, times=1):
        """Inject failures: an HTTP status, a dropped connection, or a lost response."""
        with self.lock:
            self.faults.append({"method": method, "prefix": prefix, "status": status,
                                "drop": drop, "after": after, "times": times})

    def rows(self, table):
        with self.lock:
            return [dict(row) for row in self.tables[table]]

    def count_calls(self, method, prefix):
        with self.lock:
            return sum(1 for m, path in self.calls if m == method and path.startswith(prefix))

    # -- auth helpers --------------------------------------------------------

    def _mint(self, user_id, email, ttl=None):
        now = int(time.time())
        claims = {
            "sub": user_id, "aud": "authenticated", "iss": f"{self.url}/auth/v1",
            "iat": now, "exp": now + int(self.access_ttl if ttl is None else ttl),
            "email": email, "role": "authenticated",
        }
        return jwt.encode(claims, self.signing_key, algorithm="ES256",
                          headers={"kid": self.kid})

    def rotate_signing_key(self):
        """New tokens use a new key; the old key keeps verifying until revoked, as in Supabase."""
        with self.lock:
            self.previous_keys[self.kid] = self.signing_key
            self.signing_key = ec.generate_private_key(ec.SECP256R1())
            self.kid = f"fake-es256-{len(self.previous_keys) + 1}"

    def revoke_previous_keys(self):
        """Tokens signed with an earlier key are refused from now on."""
        with self.lock:
            self.previous_keys.clear()

    def _keys(self):
        with self.lock:
            return {**self.previous_keys, self.kid: self.signing_key}

    def _jwks(self):
        keys = []
        for kid, key in self._keys().items():
            jwk = json.loads(ECAlgorithm.to_jwk(key.public_key()))
            jwk.update(kid=kid, alg="ES256", use="sig")
            keys.append(jwk)
        return {"keys": keys}

    def _subject(self, headers):
        if headers.get("apikey") != self.publishable_key:
            raise Refusal(401, "invalid api key")
        bearer = headers.get("Authorization", "")
        if not bearer.startswith("Bearer "):
            raise Refusal(401, "missing token")
        token = bearer[7:]
        if token == self.publishable_key:
            return None
        try:
            key = self._keys().get(jwt.get_unverified_header(token).get("kid"))
            if key is None:
                raise jwt.InvalidTokenError("unknown or revoked signing key")
            claims = jwt.decode(token, key.public_key(), algorithms=["ES256"],
                                audience="authenticated", issuer=f"{self.url}/auth/v1")
        except jwt.InvalidTokenError:
            raise Refusal(401, "invalid token") from None
        return claims["sub"]

    # -- simplified row security ----------------------------------------------

    def _profile(self, subject):
        return next((row for row in self.tables["profile"] if row.get("auth_user_id") == subject
                     and row["is_active"]), None)

    def _node(self, node_id):
        return next((row for row in self.tables["node"] if row["node_id"] == node_id), None)

    def _membership(self, profile_id, node_id):
        return next((row for row in self.tables["node_membership"]
                     if row["profile_id"] == profile_id and row["node_id"] == node_id), None)

    def _is_admin(self, profile):
        return profile is not None and any(
            row["profile_id"] == profile["profile_id"] and row["role"] == "administrator"
            for row in self.tables["user_role"])

    def _is_operator(self, profile):
        return profile is not None and any(row["profile_id"] == profile["profile_id"]
                                           for row in self.tables["user_role"])

    def _can_write(self, profile, node_id):
        if profile is None:
            return False
        membership = self._membership(profile["profile_id"], str(node_id))
        node = self._node(str(node_id))
        return bool(membership and membership["status"] == "approved" and node
                    and node["status"] == "approved")

    def _can_read(self, profile, node_id):
        return self._is_admin(profile) or self._can_write(profile, node_id)

    def _visible(self, table, profile):
        if profile is None:
            return []
        if table == "alert_detail":
            rows = []
            for alert in self.tables["alert"]:
                prediction = next(p for p in self.tables["prediction"]
                                  if p["prediction_id"] == alert["prediction_id"])
                traffic = next(t for t in self.tables["network_traffic"]
                               if t["traffic_id"] == prediction["traffic_id"])
                rows.append({**alert, "predicted_label": prediction["predicted_label"],
                             "confidence_score": prediction["confidence_score"],
                             "model_name": prediction["model_name"],
                             "source_ip": traffic["source_ip"],
                             "destination_ip": traffic["destination_ip"],
                             **{key: prediction.get(key) for key in SCORE_KEYS},
                             **{key: prediction.get(key) for key in TYPE_KEYS},
                             **({key: traffic.get(key) for key in DETAIL_TRAFFIC_KEYS}
                                if self.directions else {})})
        else:
            rows = list(self.tables[table])
        if table in NODE_SCOPED:
            return [row for row in rows if self._can_read(profile, row["node_id"])]
        if table in ("profile", "user_role", "node_membership"):
            if self._is_admin(profile):
                return rows
            return [row for row in rows if row["profile_id"] == profile["profile_id"]]
        if table == "node":
            if self._is_admin(profile):
                return rows
            mine = {row["node_id"] for row in self.tables["node_membership"]
                    if row["profile_id"] == profile["profile_id"]}
            return [row for row in rows if row["node_id"] in mine]
        if table == "model_manifest":
            return [row for row in rows if self._is_operator(profile)
                    and row["status"] in ("published", "active", "superseded")]
        if table in ("model_summary", "deployment_summary", "training_summary"):
            return rows if self._is_operator(profile) else []
        raise Refusal(404, "unknown resource")

    # -- PostgREST reads -----------------------------------------------------

    def _select(self, table, query, profile):
        if table == "prediction" and not self.attack_scores and any(
                name == "select" and "attack_" in value for name, value in query):
            raise Refusal(400, "column does not exist")
        if table == "prediction" and not self.attack_types and any(
                name == "select" and "attack_type" in value for name, value in query):
            raise Refusal(400, "column does not exist")
        if table in ("network_traffic", "alert_detail") and not self.directions and any(
                (name == "select" and "direction" in value) or name == "direction"
                or (name in ("and", "or") and "direction." in value) for name, value in query):
            raise Refusal(400, "column does not exist")
        rows = self._visible(table, profile)
        for name, value in query:
            if name in ("select", "order", "limit", "offset"):
                continue
            if name in ("and", "or"):
                conditions = [_condition(item) for item in _split_top(value.strip()[1:-1])]
                check = all if name == "and" else any
                rows = [row for row in rows
                        if check(_matches(row, *condition) for condition in conditions)]
                continue
            operator, _, operand = value.partition(".")
            rows = [row for row in rows if _matches(row, name, operator, operand)]
        order = dict(query).get("order")
        if order:
            for part in reversed(order.split(",")):
                column, _, direction = part.partition(".")
                rows.sort(key=lambda row: (row.get(column) is None, row.get(column)),
                          reverse=direction == "desc")
        offset = int(dict(query).get("offset", 0))
        limit = int(dict(query).get("limit", 1000))
        return rows[offset:offset + limit]

    # -- RPC -----------------------------------------------------------------

    def _rpc(self, name, body, profile):
        handler = getattr(self, "_rpc_" + name, None)
        if handler is None:
            raise Refusal(404, "unknown function")
        if profile is None:
            raise Refusal(401, "authentication required")
        return handler(body, profile)

    def _require_writer(self, body, profile, node_key="p_node_id"):
        if body.get("p_profile_id") != profile["profile_id"] or not self._can_write(
                profile, body.get(node_key)):
            raise Refusal(403, "access denied")

    def _rpc_report_node_health(self, body, profile):
        """Like the database: an approved member's report, stamped with the server's own time."""
        node_id = body.get("p_node_id")
        if not self._can_write(profile, node_id):
            raise Refusal(403, "access denied")
        health = body.get("p_health")
        keys = {"app_version", "deployment_id", "capture_status", "pending_events",
                "dropped_events", "rejected_events"}
        states = ("idle", "starting", "running", "paused", "stopping", "error")
        if (not isinstance(health, dict) or set(health) - keys
                or health.get("capture_status") not in states):
            raise Refusal(400, "invalid health report")
        received = datetime.now(timezone.utc).isoformat()
        row = {"node_id": node_id, "reported_by": profile["profile_id"], "received_at": received,
               **health}
        with self.lock:
            self.tables["node_health"] = [r for r in self.tables["node_health"]
                                          if r["node_id"] != node_id] + [row]
            node = self._node(node_id)
            if node is not None:
                node["last_seen_at"] = received
        return received

    def _rpc_current_node_access(self, body, profile):
        return self._can_write(profile, body["p_node_id"])

    def _rpc_port_scan_policy_supported(self, body, profile):
        if not self.port_scan:
            raise Refusal(404, "unknown function")
        return True

    def _rpc_home_chatter_supported(self, body, profile):
        if not self.home_chatter:
            raise Refusal(404, "unknown function")
        return True

    def _rpc_request_enrollment(self, body, profile):
        node_id = str(uuid.UUID(body["p_node_id"]))
        if self._node(node_id) is None:
            self.insert("node", {"node_id": node_id, "display_name": body["p_display_name"],
                                 "hostname_hint": body.get("p_hostname_hint"),
                                 "status": "pending"})
        membership = self._membership(profile["profile_id"], node_id)
        if membership is None:
            membership = self.insert("node_membership", {
                "node_id": node_id, "profile_id": profile["profile_id"], "status": "pending",
                "is_default": False, "requested_at": _now_text(), "decided_at": None,
            })
        return {"node_id": node_id, "status": membership["status"],
                "is_default": membership["is_default"]}

    def _rpc_detection_statistics(self, body, profile):
        predictions = [row for row in self._visible("prediction", profile)
                       if row["node_id"] == body["p_node_id"]]
        alerts = [row for row in self._visible("alert", profile)
                  if row["node_id"] == body["p_node_id"]]
        latencies = [row["latency_ms"] for row in predictions]
        return {
            "total_flows": len(predictions),
            "attack_count": sum(row["predicted_label"] == "Attack" for row in predictions),
            "normal_count": sum(row["predicted_label"] == "Normal" for row in predictions),
            "avg_latency_ms": sum(latencies) / len(latencies) if latencies else None,
            "avg_confidence": None,
            "last_prediction_at": max((row["prediction_timestamp"] for row in predictions),
                                      default=None),
            "alerts_total": len(alerts),
            "alerts_open": sum(row["alert_status"] == "Open" for row in alerts),
        }

    def _rpc_traffic_source_counts(self, body, profile):
        counts = {}
        for row in self._visible("network_traffic", profile):
            if row["node_id"] == body["p_node_id"]:
                counts[row["dataset_source"]] = counts.get(row["dataset_source"], 0) + 1
        return [{"dataset_source": key, "flow_count": value} for key, value in counts.items()]

    def _rpc_system_log_filter_options(self, body, profile):
        rows = [row for row in self._visible("system_log", profile)
                if row["node_id"] == body["p_node_id"]]
        return {
            "modules": sorted({row["module"] for row in rows}),
            "statuses": sorted({row["status"] for row in rows}),
            "models": sorted({row["model_name"] for row in rows if row.get("model_name")}),
        }

    def _rpc_store_flow_batch(self, body, profile):
        self._require_writer(body, profile)
        events = body.get("p_events")
        if not isinstance(events, list) or not 1 <= len(events) <= 50:
            raise Refusal(400, "batch must contain 1 to 50 events")
        allowed = {"event_uuid", "event_time", "capture_id", "model_id", "deployment_id",
                   "traffic", "prediction", "alert"}
        plan = []
        for event in events:
            if not isinstance(event, dict) or set(event) - allowed or event.get(
                    "prediction", {}).get("predicted_label") not in ("Normal", "Attack"):
                raise Refusal(400, "invalid flow")
            known = set(PREDICTION_KEYS)
            if not self.attack_scores:
                known -= set(SCORE_KEYS)
            if not self.attack_types:
                known -= set(TYPE_KEYS)
            if set(event["prediction"]) - known:
                raise Refusal(400, "invalid flow")
            if not _score_matches_policy(event["prediction"]) or not _type_matches_policy(
                    event["prediction"], self.port_scan):
                raise Refusal(400, "invalid flow reference or value")
            traffic_keys = TRAFFIC_KEYS | ({"direction"} if self.directions else set())
            if not isinstance(event.get("traffic"), dict) or set(event["traffic"]) - traffic_keys:
                raise Refusal(400, "invalid flow")
            if event["traffic"].get("direction") not in (None, *DIRECTIONS):
                raise Refusal(400, "invalid flow values")
            if event.get("capture_id") is not None:
                capture = next((row for row in self.tables["capture_session"]
                                if row["capture_id"] == event["capture_id"]), None)
                if capture is None or capture["node_id"] != body["p_node_id"]:
                    raise Refusal(400, "invalid flow reference")
            previous = next((row for row in self.tables["ingest_event"]
                             if row["event_uuid"] == event["event_uuid"]), None)
            if previous is not None and (previous["payload"] != event
                                         or previous["node_id"] != body["p_node_id"]):
                raise Refusal(409, "event conflict")
            plan.append((event, previous))
        answer = []
        for event, previous in plan:
            if previous is None:
                stamp = event["event_time"][:19].replace("T", " ")
                traffic = self.insert("network_traffic", {
                    **event["traffic"], "node_id": body["p_node_id"],
                    "owner_profile_id": profile["profile_id"], "capture_id": event["capture_id"],
                    "timestamp": stamp,
                })
                prediction = self.insert("prediction", {
                    **event["prediction"], "node_id": body["p_node_id"],
                    "owner_profile_id": profile["profile_id"],
                    "traffic_id": traffic["traffic_id"], "model_id": event["model_id"],
                    "deployment_id": event["deployment_id"], "prediction_timestamp": stamp,
                    "alert_created": 1 if event.get("alert") else 0,
                })
                alert = None
                if event.get("alert"):
                    alert = self.insert("alert", {
                        "node_id": body["p_node_id"], "owner_profile_id": profile["profile_id"],
                        "prediction_id": prediction["prediction_id"],
                        "severity_level": event["alert"].get("severity_level", "High"),
                        "alert_status": event["alert"].get("alert_status", "Open"),
                        "description": event["alert"].get("description"), "detected_at": stamp,
                    })
                log = self.insert("system_log", {
                    "node_id": body["p_node_id"], "profile_id": profile["profile_id"],
                    "module": "detection", "action": "flow_accepted", "status": "success",
                    "message": None, "model_name": None, "run_id": None,
                    "prediction_id": prediction["prediction_id"], "timestamp": stamp,
                    "event_uuid": None, "dataset_filename": None, "ip_address": None,
                })
                previous = self.insert("ingest_event", {
                    "event_uuid": event["event_uuid"], "node_id": body["p_node_id"],
                    "owner_profile_id": profile["profile_id"], "payload": event,
                    "traffic_id": traffic["traffic_id"],
                    "prediction_id": prediction["prediction_id"],
                    "alert_id": alert["alert_id"] if alert else None,
                    "audit_log_id": log["log_id"], "fresh": True,
                })
                replayed = False
            else:
                replayed = True
            answer.append({
                "event_uuid": event["event_uuid"], "traffic_id": str(previous["traffic_id"]),
                "prediction_id": str(previous["prediction_id"]),
                "alert_id": None if previous["alert_id"] is None else str(previous["alert_id"]),
                "audit_log_id": str(previous["audit_log_id"]), "replayed": replayed,
                "persistence": "committed",
            })
        return answer

    # -- release 0.8: addresses and incidents (20261130010000) ----------------------------------

    def _require_directions(self):
        if not self.directions:
            raise Refusal(404, "unknown function")

    def _chatter_filter(self, body):
        """``p_chatter`` (20261207010000): absent or None = every alert. A database without the
        migration has no function taking it, which PostgREST answers with 404."""
        if "p_chatter" not in body:
            return None
        if not self.home_chatter:
            raise Refusal(404, "unknown function")
        chatter = body["p_chatter"]
        if chatter is not None and not isinstance(chatter, bool):
            raise Refusal(400, "invalid input syntax for type boolean")
        return chatter

    def _flows(self, profile):
        """(traffic, prediction, alert or None) for every flow the profile may read."""
        traffic = {row["traffic_id"]: row for row in self._visible("network_traffic", profile)}
        alerts = {row["prediction_id"]: row for row in self._visible("alert", profile)}
        for prediction in self._visible("prediction", profile):
            flow = traffic.get(prediction["traffic_id"])
            if flow is not None:
                yield flow, prediction, alerts.get(prediction["prediction_id"])

    def _rpc_address_summary(self, body, profile):
        self._require_directions()
        node, since, address = body.get("p_node_id"), body.get("p_since"), body.get("p_address")
        order, limit, offset = (body.get("p_order", "attacks"), body.get("p_limit", 50),
                                body.get("p_offset", 0))
        if (order not in ("attacks", "recent") or not isinstance(limit, int)
                or not 1 <= limit <= 100 or not isinstance(offset, int)
                or not 0 <= offset <= 1_000_000
                or (since is not None and not _STAMP.fullmatch(str(since)))
                or (address is not None and len(str(address)) > 64)):
            raise Refusal(400, "invalid address query")
        groups = {}
        for flow, prediction, alert in self._flows(profile):
            remote = _remote(flow)
            if (remote is None or (node is not None and flow["node_id"] != node)
                    or (since is not None and flow["timestamp"] < since)
                    or (address is not None and remote != address)):
                continue
            row = groups.setdefault((flow["node_id"], remote), {
                "node_id": flow["node_id"], "address": remote, "flows": 0, "incoming": 0,
                "outgoing": 0, "attacks": 0, "alerts": 0, "open_alerts": 0, "first_seen": None,
                "last_seen": None, "types": set(), "ports": set(), "live": False})
            row["flows"] += 1
            row[flow["direction"]] += 1
            row["attacks"] += prediction["predicted_label"] == "Attack"
            if alert is not None:
                row["alerts"] += 1
                row["open_alerts"] += alert["alert_status"] == "Open"
            stamp = flow["timestamp"]
            row["first_seen"] = min(filter(None, (row["first_seen"], stamp)))
            row["last_seen"] = max(filter(None, (row["last_seen"], stamp)))
            if prediction.get("attack_type"):
                row["types"].add(prediction["attack_type"])
            if flow["direction"] == "incoming" and (flow.get("destination_port") or 0) > 0:
                row["ports"].add(flow["destination_port"])
            row["live"] = row["live"] or flow.get("dataset_source") == "live_capture"
        rows = sorted(groups.values(), key=lambda row: row["address"])
        rows.sort(key=lambda row: row["last_seen"], reverse=True)
        if order == "attacks":
            rows.sort(key=lambda row: row["attacks"], reverse=True)
        return [{**row, "types": sorted(row["types"]), "ports": _first_twenty(row["ports"]),
                 "port_count": len(row["ports"])} for row in rows[offset:offset + limit]]

    def _rpc_alert_incidents(self, body, profile):
        self._require_directions()
        node = body.get("p_node_id")
        date_from, date_to = body.get("p_from"), body.get("p_to")
        status, kind, way = body.get("p_status"), body.get("p_type"), body.get("p_direction")
        limit, offset = body.get("p_limit", 50), body.get("p_offset", 0)
        chatter = self._chatter_filter(body)
        if (not isinstance(limit, int) or not 1 <= limit <= 100 or not isinstance(offset, int)
                or not 0 <= offset <= 1_000_000
                or any(value is not None and not _STAMP.fullmatch(str(value))
                       for value in (date_from, date_to))
                or status not in (None, "Open", "Acknowledged", "Resolved")
                or way not in (None, "incoming", "outgoing")
                or (kind is not None and len(str(kind)) > 40)):
            raise Refusal(400, "invalid incident query")
        streams = {}
        for flow, prediction, alert in self._flows(profile):
            remote = _remote(flow)
            if (alert is None or remote is None
                    or (node is not None and alert["node_id"] != node)
                    or (date_from is not None and alert["detected_at"] < date_from)
                    or (date_to is not None and alert["detected_at"] > date_to)
                    or (status is not None and alert["alert_status"] != status)
                    or (kind is not None and prediction.get("attack_type") != kind)
                    or (way is not None and flow["direction"] != way)
                    or (chatter is not None and _is_chatter(alert) != chatter)):
                continue
            streams.setdefault((alert["node_id"], remote, flow["direction"]), []).append(
                (alert, prediction, flow))
        incidents = []
        for (node_id, remote, direction), items in streams.items():
            items.sort(key=lambda item: item[0]["detected_at"])
            current, previous = None, None
            for alert, prediction, flow in items:
                moment = _parse_time(alert["detected_at"])
                if current is None or previous is None or moment - previous > INCIDENT_GAP:
                    current = {"node_id": node_id, "address": remote, "direction": direction,
                               "first_at": alert["detected_at"], "alerts": 0, "open_alerts": 0,
                               "acknowledged_alerts": 0, "types": set(), "ports": set(),
                               "live": False}
                    incidents.append(current)
                current["last_at"] = alert["detected_at"]
                current["alerts"] += 1
                current["open_alerts"] += alert["alert_status"] == "Open"
                current["acknowledged_alerts"] += alert["alert_status"] == "Acknowledged"
                if prediction.get("attack_type"):
                    current["types"].add(prediction["attack_type"])
                if direction == "incoming" and (flow.get("destination_port") or 0) > 0:
                    current["ports"].add(flow["destination_port"])
                current["live"] = current["live"] or flow.get("dataset_source") == "live_capture"
                previous = moment
        incidents.sort(key=lambda row: (row["address"], row["direction"]))
        incidents.sort(key=lambda row: row["last_at"], reverse=True)
        return [{**row, "types": sorted(row["types"]), "ports": _first_twenty(row["ports"]),
                 "port_count": len(row["ports"])} for row in incidents[offset:offset + limit]]

    def _rpc_set_incident_status(self, body, profile):
        self._require_directions()
        node, address, way = body.get("p_node_id"), body.get("p_address"), body.get("p_direction")
        first, last, status = body.get("p_first"), body.get("p_last"), body.get("p_status")
        chatter = self._chatter_filter(body)
        if (status not in ("Open", "Acknowledged", "Resolved")
                or way not in ("incoming", "outgoing")
                or not isinstance(address, str) or not 2 <= len(address) <= 64
                or not all(isinstance(value, str) and _STAMP.fullmatch(value)
                           for value in (first, last)) or first > last):
            raise Refusal(400, "invalid incident")
        if not self._can_write(profile, node):
            raise Refusal(403, "access denied")
        changed = 0
        with self.lock:
            for flow, _prediction, alert in list(self._flows(profile)):
                if (alert is not None and alert["node_id"] == node
                        and flow.get("direction") == way and _remote(flow) == address
                        and first <= alert["detected_at"] <= last
                        and alert["alert_status"] != status
                        and (chatter is None or _is_chatter(alert) == chatter)):
                    alert["alert_status"] = status
                    changed += 1
        return changed

    def _rpc_open_cloud_capture(self, body, profile):
        self._require_writer(body, profile)
        if body.get("p_source") not in ("csv", "pcap", "live", "manual"):
            raise Refusal(400, "invalid capture")
        if not any(row["deployment_id"] == body["p_deployment_id"] and row["status"] == "active"
                   for row in self.tables["model_manifest"]):
            raise Refusal(409, "active model unavailable")
        capture = next((row for row in self.tables["capture_session"]
                        if row["capture_uuid"] == body["p_capture_uuid"]), None)
        if capture is None:
            capture = self.insert("capture_session", {
                "capture_uuid": body["p_capture_uuid"], "node_id": body["p_node_id"],
                "owner_profile_id": profile["profile_id"],
                "deployment_id": body["p_deployment_id"], "interface": body["p_source"],
                "bpf_filter": body.get("p_filter", ""), "started_at": _now_text(),
                "finished_at": None, "packets_captured": 0, "packets_dropped": 0,
                "flows_emitted": 0, "status": "running", "closed_at": None,
            })
        elif (capture["node_id"], capture["owner_profile_id"], capture["deployment_id"]) != (
                body["p_node_id"], profile["profile_id"], body["p_deployment_id"]):
            raise Refusal(409, "capture conflict")
        return {"capture_id": str(capture["capture_id"]), "status": capture["status"]}

    def _rpc_finalize_cloud_capture(self, body, profile):
        values = body.get("p_values") or {}
        state = values.get("status")
        if state not in ("stopped", "completed", "error"):
            raise Refusal(400, "invalid terminal state")
        capture = next((row for row in self.tables["capture_session"]
                        if row["capture_id"] == body["p_capture_id"]
                        and row["owner_profile_id"] == profile["profile_id"]), None)
        if capture is None:
            raise Refusal(403, "capture unavailable")
        if capture["closed_at"] is None:
            capture.update(status=state, closed_at=_now_text(), finished_at=_now_text())
        for key in ("packets_captured", "packets_dropped", "flows_emitted"):
            capture[key] = max(capture[key], int(values.get(key) or 0))
        return {"capture_id": str(capture["capture_id"]), "status": capture["status"]}

    def _rpc_create_operational_report(self, body, profile):
        self._require_writer(body, profile)
        selected = sorted(set(body.get("p_alert_ids") or []))
        if not 1 <= len(selected) <= 250:
            raise Refusal(400, "select 1 to 250 alerts")
        existing = next((row for row in self.tables["report"]
                         if row.get("report_uuid") == body["p_request_id"]), None)
        if existing:
            linked = sorted(row["alert_id"] for row in self.tables["report_alert"]
                            if row["report_id"] == existing["report_id"])
            if linked != selected or existing["owner_profile_id"] != profile["profile_id"]:
                raise Refusal(409, "report identity conflict")
            return {"report_id": str(existing["report_id"]), "replayed": True}
        available = {row["alert_id"] for row in self.tables["alert"]
                     if row["node_id"] == body["p_node_id"]}
        if not set(selected) <= available:
            raise Refusal(400, "selected evidence unavailable")
        report = self.insert("report", {
            "node_id": body["p_node_id"], "owner_profile_id": profile["profile_id"],
            "report_uuid": body["p_request_id"], "report_type": "Operational evidence",
            "generated_at": _now_text(), "run_id": None,
        })
        for alert_id in selected:
            self.insert("report_alert", {"report_id": report["report_id"], "alert_id": alert_id,
                                         "node_id": body["p_node_id"]})
        return {"report_id": str(report["report_id"]), "replayed": False}

    def _rpc_append_system_log(self, body, profile):
        self._require_writer(body, profile)
        values = body.get("p_values") or {}
        if set(values) - {"module", "action", "status", "message", "model_name", "timestamp"}:
            raise Refusal(400, "invalid log entry")
        existing = next((row for row in self.tables["system_log"]
                         if row.get("event_uuid") == body["p_event_uuid"]), None)
        if existing:
            if any(existing.get(key) != values.get(key) for key in values):
                raise Refusal(409, "log conflict")
            return {"log_id": str(existing["log_id"]), "replayed": True}
        row = self.insert("system_log", {
            **values, "node_id": body["p_node_id"], "profile_id": profile["profile_id"],
            "event_uuid": body["p_event_uuid"], "run_id": None, "prediction_id": None,
            "dataset_filename": None, "ip_address": None,
        })
        return {"log_id": str(row["log_id"]), "replayed": False}

    # -- Retention (6B.3): server receipt times decide age, never the computer's clock ----------

    def _retention_cutoffs(self, body, profile):
        if not self._is_admin(profile):
            raise Refusal(403, "access denied")
        operational = body.get("p_operational_days", 30)
        reports = body.get("p_report_days", 90)
        if not (isinstance(operational, int) and isinstance(reports, int)
                and 30 <= operational <= 3650 and 90 <= reports <= 3650):
            raise Refusal(400, "invalid retention policy")
        now = datetime.now(timezone.utc)
        return now - timedelta(days=operational), now - timedelta(days=reports)

    def _retention_flows(self, ops, reps):
        """Old predictions whose alert no kept report cites."""
        kept = {report["report_id"] for report in self.tables["report"]
                if not _before(report["created_at"], reps)}
        held = {link["alert_id"] for link in self.tables["report_alert"]
                if link["report_id"] in kept}
        alerts = {row["prediction_id"]: row["alert_id"] for row in self.tables["alert"]}
        return sorted(row["prediction_id"] for row in self.tables["prediction"]
                      if _before(row["created_at"], ops)
                      and alerts.get(row["prediction_id"]) not in held)

    def _retention_logs(self, ops, reps):
        """Old standalone logs; cleanup audits last as long as reports."""
        anchors = {row["audit_log_id"] for row in self.tables["ingest_event"]}
        return sorted(row["log_id"] for row in self.tables["system_log"]
                      if row.get("prediction_id") is None and row["log_id"] not in anchors
                      and _before(row["created_at"],
                                  reps if row.get("module") == "Retention" else ops))

    def _retention_sessions(self, ops):
        used = {row.get("capture_id") for row in self.tables["network_traffic"]}
        return sorted(row["capture_id"] for row in self.tables["capture_session"]
                      if _before(row.get("closed_at"), ops) and row["capture_id"] not in used)

    def _rpc_retention_preview(self, body, profile):
        ops, reps = self._retention_cutoffs(body, profile)
        with self.lock:
            flows = set(self._retention_flows(ops, reps))
            kept = {report["report_id"] for report in self.tables["report"]
                    if not _before(report["created_at"], reps)}
            held = {link["alert_id"] for link in self.tables["report_alert"]
                    if link["report_id"] in kept}
            suspect = {}
            for row in self.tables["ingest_event"]:
                drift = (_parse_time(row["payload"]["event_time"])
                         - _parse_time(row["created_at"])).total_seconds()
                if drift > 300 or drift < -8 * 86400:
                    suspect[row["node_id"]] = suspect.get(row["node_id"], 0) + 1
            counted = ("network_traffic", "prediction", "alert", "report", "system_log",
                       "ingest_event")
            models = {}
            for row in self.tables["model_manifest"]:
                models[row["status"]] = models.get(row["status"], 0) + 1
            return {
                "operational_cutoff": ops.isoformat(), "report_cutoff": reps.isoformat(),
                "expiring": {
                    "reports": sum(report["report_id"] not in kept
                                   for report in self.tables["report"]),
                    "flows": len(flows),
                    "alerts": sum(row["prediction_id"] in flows for row in self.tables["alert"]),
                    "logs": len(self._retention_logs(ops, reps)),
                    "closed_sessions": len(self._retention_sessions(ops)),
                },
                "kept": {
                    "alerts_held_by_reports": sum(
                        row["alert_id"] in held and _before(row["created_at"], ops)
                        for row in self.tables["alert"]),
                    "active_sessions": sum(row.get("closed_at") is None
                                           for row in self.tables["capture_session"]),
                },
                "suspect_client_times": suspect,
                "capacity": {
                    "database_bytes": 12 * 1024 * 1024
                    + 2048 * sum(len(self.tables[name]) for name in counted),
                    "tables": {name: 2048 * len(self.tables[name]) for name in counted},
                    "rows": {name: len(self.tables[name]) for name in counted},
                    "oldest": {name: min((row["created_at"] for row in self.tables[name]),
                                         default=None)
                               for name in ("prediction", "system_log", "report")},
                },
                "models_kept": models,
            }

    def _rpc_retention_apply(self, body, profile):
        ops, reps = self._retention_cutoffs(body, profile)
        size = body.get("p_batch_size", 500)
        if not body.get("p_request_id") or not isinstance(size, int) or not 1 <= size <= 5000:
            raise Refusal(400, "invalid retention request")
        identity = (profile["profile_id"], body.get("p_operational_days", 30),
                    body.get("p_report_days", 90), size)
        with self.lock:
            previous = self.retention_runs.get(body["p_request_id"])
            if previous is not None:
                if previous[0] != identity:
                    raise Refusal(409, "retention request conflict")
                return {**previous[1], "replayed": True}
            tables = self.tables

            def remove(table, doomed):
                before = len(tables[table])
                tables[table] = [row for row in tables[table] if not doomed(row)]
                return before - len(tables[table])

            reports = {row["report_id"] for row in tables["report"]
                       if _before(row["created_at"], reps)}
            reports = set(sorted(reports)[:size])
            links = remove("report_alert", lambda row: row["report_id"] in reports)
            removed_reports = remove("report", lambda row: row["report_id"] in reports)
            cited = {row["alert_id"] for row in tables["report_alert"]}
            alert_of = {row["prediction_id"]: row["alert_id"] for row in tables["alert"]}
            flows = set([key for key in self._retention_flows(ops, reps)
                         if alert_of.get(key) not in cited][:size])
            audits = {row["audit_log_id"] for row in tables["ingest_event"]
                      if row["prediction_id"] in flows}
            events = remove("ingest_event", lambda row: row["prediction_id"] in flows)
            logs = remove("system_log", lambda row: row.get("prediction_id") in flows
                          or row["log_id"] in audits)
            alerts = remove("alert", lambda row: row["prediction_id"] in flows)
            traffic = {row["traffic_id"] for row in tables["prediction"]
                       if row["prediction_id"] in flows}
            removed_flows = remove("prediction", lambda row: row["prediction_id"] in flows)
            removed_traffic = remove("network_traffic", lambda row: row["traffic_id"] in traffic)
            old_logs = set(self._retention_logs(ops, reps)[:size])
            logs += remove("system_log", lambda row: row["log_id"] in old_logs)
            sessions = set(self._retention_sessions(ops)[:size])
            closed = remove("capture_session", lambda row: row["capture_id"] in sessions)
            counts = {"reports": removed_reports, "report_links": links, "flows": removed_flows,
                      "alerts": alerts, "events": events, "traffic": removed_traffic,
                      "logs": logs, "closed_sessions": closed}
            answer = {
                "request_id": body["p_request_id"], "removed": counts,
                "operational_cutoff": ops.isoformat(), "report_cutoff": reps.isoformat(),
                "more": bool(any(_before(row["created_at"], reps) for row in tables["report"])
                             or self._retention_flows(ops, reps)
                             or self._retention_logs(ops, reps)
                             or self._retention_sessions(ops)),
            }
            self.insert("system_log", {
                "node_id": None, "profile_id": profile["profile_id"], "module": "Retention",
                "action": "retention_batch", "status": "Success",
                "message": f"Removed {removed_flows} flows ({alerts} alerts), {logs} log "
                           f"entries, {removed_reports} reports and {closed} closed capture "
                           f"sessions; policy {identity[1]}/{identity[2]} days.",
                "model_name": None, "run_id": None, "prediction_id": None,
                "timestamp": _now_text(), "event_uuid": None, "dataset_filename": None,
                "ip_address": None,
            })
            self.retention_runs[body["p_request_id"]] = (identity, answer)
            return answer

    # -- Edge Function -------------------------------------------------------

    def _account_admin(self, body, profile):
        if not self._is_admin(profile):
            raise Refusal(403, "access_denied")
        request_id = body.get("request_id")
        stored = self.admin_requests.get(request_id)
        command = {key: value for key, value in body.items() if key != "request_id"}
        public = {key: value for key, value in command.items() if key != "password"}
        if stored is not None:
            if stored[0] != public:
                raise Refusal(409, "request_conflict")
            return stored[1]
        action = command.get("action")
        if action == "create_account":
            password = command.get("password", "")
            if not re.fullmatch(r"(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{12,128}",
                                password or ""):
                raise Refusal(400, "invalid_account")
            if command["email"].lower() in self.users or any(
                    row["username"] == command["username"] for row in self.tables["profile"]):
                raise Refusal(409, "request_conflict")
            created = self.add_user(command["email"], password, command["username"],
                                    command.get("role", "analyst"))
            result = {"status": "completed", "profile_id": created["profile_id"]}
        elif action == "membership":
            if command.get("status") not in ("approved", "revoked"):
                raise Refusal(400, "invalid_request")
            if command["status"] == "approved":
                self.approve(command["profile_id"], command["node_id"],
                             default=bool(command.get("is_default")))
            else:
                self.revoke(command["profile_id"], command["node_id"])
            result = {"status": "completed"}
        elif action in ("role", "account_status"):
            target = command.get("profile_id")
            if target == profile["profile_id"]:
                raise Refusal(403, "access_denied")
            if action == "role":
                self.tables["user_role"] = [row for row in self.tables["user_role"]
                                            if row["profile_id"] != target]
                self.insert("user_role", {"profile_id": target, "role": command["role"]})
            else:
                for row in self.tables["profile"]:
                    if row["profile_id"] == target:
                        row["is_active"] = bool(command["is_active"])
            result = {"status": "completed"}
        else:
            raise Refusal(400, "invalid_request")
        self.admin_requests[request_id] = (public, result)
        return result

    # -- HTTP ----------------------------------------------------------------

    def _fault(self, method, path):
        with self.lock:
            for fault in self.faults:
                if fault["method"] == method and path.startswith(fault["prefix"]):
                    fault["times"] -= 1
                    if fault["times"] <= 0:
                        self.faults.remove(fault)
                    return fault
        return None

    def _dispatch(self, method, path, query, headers, body):
        if path == "/auth/v1/.well-known/jwks.json":
            return 200, self._jwks()
        if path == "/auth/v1/token":
            self._subject(headers)
            grant = dict(query).get("grant_type")
            if grant == "password":
                user = self.users.get(str(body.get("email", "")).lower())
                profile = user and next(row for row in self.tables["profile"]
                                        if row["profile_id"] == user["profile_id"])
                if not user or user["password"] != body.get("password"):
                    raise Refusal(400, "invalid_grant")
                if not profile or not profile["is_active"]:
                    raise Refusal(400, "user_banned")
                email = str(body["email"]).lower()
            elif grant == "refresh_token":
                self.refresh_grants += 1
                email = self.refresh_tokens.pop(body.get("refresh_token"), None)
                if email is None:
                    raise Refusal(400, "invalid_grant")
                user = self.users[email]
            else:
                raise Refusal(400, "unsupported_grant_type")
            refresh = secrets.token_urlsafe(24)
            self.refresh_tokens[refresh] = email
            return 200, {"access_token": self._mint(user["user_id"], email),
                         "refresh_token": refresh, "token_type": "bearer",
                         "expires_in": self.access_ttl}
        if path == "/auth/v1/logout":
            subject = self._subject(headers)
            self.logouts.append((subject, dict(query).get("scope")))
            return 204, None
        if path.startswith("/storage/v1/object/sign/models/"):
            object_path = urllib.parse.unquote(path[len("/storage/v1/object/sign/models/"):])
            if method == "POST":
                profile = self._profile(self._subject(headers))
                if not any(row["object_path"] == object_path
                           for row in self._visible("model_manifest", profile)):
                    raise Refusal(400, "object not found")
                token = secrets.token_urlsafe(16)
                self.signed[token] = (object_path, time.time() + int(body.get("expiresIn", 60)))
                quoted = urllib.parse.quote(object_path, safe="/")
                return 200, {"signedURL": f"/object/sign/models/{quoted}?token={token}"}
            token = dict(query).get("token")
            granted = self.signed.get(token)
            if not granted or granted[0] != object_path or granted[1] < time.time():
                raise Refusal(400, "invalid signature")
            return 200, self.objects[object_path]
        subject = self._subject(headers)
        profile = self._profile(subject) if subject else None
        if path == "/functions/v1/account_admin":
            if profile is None:
                raise Refusal(401, "authentication_required")
            return 200, self._account_admin(body, profile)
        if path.startswith("/rest/v1/rpc/"):
            return 200, self._rpc(path[len("/rest/v1/rpc/"):], body or {}, profile)
        if path.startswith("/rest/v1/") and method == "GET":
            if profile is None and subject is not None:
                return 200, []
            return 200, self._select(path[len("/rest/v1/"):], query, profile)
        if path.startswith("/rest/v1/") and method == "PATCH":
            return 200, self._update(path[len("/rest/v1/"):], query, body or {}, profile)
        raise Refusal(404, "not found")

    def _update(self, table, query, values, profile):
        """The alert_update policy: column grants, then writers on the row's node only.

        Like PostgREST with return=representation, rows hidden by the policy are
        simply not updated and the response is an empty list.
        """
        if (table != "alert" or profile is None or not isinstance(values, dict) or not values
                or set(values) - {"alert_status", "description"}):
            raise Refusal(403, "permission denied")
        filters = dict(query)
        updated = []
        for row in self.tables["alert"]:
            if (filters.get("alert_id") == f"eq.{row['alert_id']}"
                    and filters.get("node_id") == f"eq.{row['node_id']}"
                    and self._can_write(profile, row["node_id"])):
                row.update(values)
                updated.append(dict(row))
        return updated

    def _handler(self):
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                pass

            def _serve(self):
                parts = urllib.parse.urlsplit(self.path)
                query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                with fake.lock:
                    fake.calls.append((self.command, parts.path))
                    offline = fake.offline
                fault = fake._fault(self.command, parts.path)
                if offline or (fault and fault["drop"]):
                    self.close_connection = True
                    self.connection.shutdown(2)
                    return
                if fault and fault["status"] and not fault["after"]:
                    return self._reply(fault["status"], {"message": "injected"})
                try:
                    body = json.loads(raw) if raw else None
                    with fake.lock:
                        status, data = fake._dispatch(self.command, parts.path, query,
                                                      self.headers, body)
                except Refusal as refusal:
                    status, data = refusal.status, {"message": refusal.message}
                if fault and fault["after"]:
                    # Committed above, response lost: the classic lost acknowledgement.
                    return self._reply(fault["status"] or 503, {"message": "lost"})
                self._reply(status, data)

            def _reply(self, status, data):
                if isinstance(data, bytes):
                    payload, kind = data, "application/octet-stream"
                else:
                    payload = b"" if data is None else json.dumps(data).encode()
                    kind = "application/json"
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                if payload:
                    self.wfile.write(payload)
                self.close_connection = True

            do_GET = do_POST = do_PATCH = _serve

        return Handler
