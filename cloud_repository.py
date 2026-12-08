"""Authenticated HTTPS repository contract used by the cloud application.

No database driver, privileged key, token persistence, or SQLite fallback.
Every socket is opened through cloud_connections so live capture can exclude it.
"""

from __future__ import annotations

import json
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from cloud_connections import owned_opener
from services.network_side import parse as parse_address

TIMEOUT_SECONDS = 10
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_BIGINT = 2**63 - 1


class RepositoryError(RuntimeError):
    def __init__(self, category: str):
        self.category = category
        self.retryable = category == "transient"
        super().__init__(f"Cloud operation failed: {category}.")


@dataclass(frozen=True)
class UserNodeContext:
    user_id: UUID
    profile_id: int
    node_id: UUID
    access_token: str = field(repr=False)

    def __post_init__(self):
        if (
            not isinstance(self.user_id, UUID)
            or not isinstance(self.node_id, UUID)
            or type(self.profile_id) is not int
            or not 0 < self.profile_id <= MAX_BIGINT
            or not self.access_token
            or any(c.isspace() for c in self.access_token)
        ):
            raise RepositoryError("validation")


@dataclass(frozen=True)
class Page:
    rows: tuple[dict[str, Any], ...]
    next_offset: int | None


@dataclass(frozen=True)
class FlowReceipt:
    event_uuid: UUID
    traffic_id: int
    prediction_id: int
    alert_id: int | None
    audit_log_id: int
    replayed: bool
    persistence: str = "committed"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RepositoryError("protocol")


# Resource -> stable order key, whether it is node-scoped.
RESOURCES = {
    "profile": ("profile_id", False),
    "user_role": ("profile_id,role", False),
    "node": ("node_id", True),
    "node_membership": ("membership_id", True),
    "node_health": ("node_id", True),
    "capture_session": ("capture_id", True),
    "network_traffic": ("traffic_id", True),
    "prediction": ("prediction_id", True),
    "alert": ("alert_id", True),
    "alert_detail": ("alert_id", True),
    "report": ("report_id", True),
    "report_alert": ("report_id,alert_id", True),
    "system_log": ("log_id", True),
    "ingest_event": ("event_uuid", True),
    "model_manifest": ("manifest_id", False),
    "training_summary": ("run_id", False),
    "model_summary": ("model_id", False),
    "deployment_summary": ("deployment_id", False),
}
FILTERS = {
    "profile_id",
    "run_id",
    "model_id",
    "deployment_id",
    "capture_id",
    "traffic_id",
    "prediction_id",
    "alert_id",
    "report_id",
    "event_uuid",
    "status",
    "module",
    "model_name",
    "alert_status",
    "predicted_label",
    "is_active",
    "dataset_source",
    "attack_type",  # release 0.7: the Alerts page's type filter
    "direction",  # release 0.8: the Alerts page's Incoming / Outgoing tabs
}
DIRECTIONS = ("incoming", "outgoing", "passing")
ADDRESS_ORDERS = ("attacks", "recent")
ID_FILTERS = {
    "profile_id",
    "run_id",
    "model_id",
    "deployment_id",
    "capture_id",
    "traffic_id",
    "prediction_id",
    "alert_id",
    "report_id",
}
# Inclusive text ranges on the legacy canonical UTC columns ("YYYY-MM-DD HH:MM:SS").
RANGE_COLUMNS = {"system_log": "timestamp", "alert_detail": "detected_at", "report": "generated_at"}
SEARCH_COLUMNS = {"system_log": ("message", "action", "dataset_filename", "model_name")}
_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")
_RPC_NAME = re.compile(r"[a-z_]{1,63}")

INSERTS = {
    "capture_session": {"interface", "bpf_filter", "started_at"},
    "report": {"report_type", "date_range_start", "date_range_end", "run_id", "generated_at"},
    "system_log": {"module", "action", "status", "message", "timestamp", "run_id", "model_name"},
}
UPDATES = {
    "capture_session": {
        "finished_at",
        "packets_captured",
        "packets_dropped",
        "flows_emitted",
        "status",
        "closed_at",
    },
    "alert": {"alert_status", "description"},
}


class CloudRepository:
    def __init__(self, project_url: str, publishable_key: str, context: UserNodeContext):
        parts = urllib.parse.urlsplit(project_url)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username
            or parts.password
            or parts.query
            or parts.fragment
            or parts.path not in {"", "/"}
            or (parts.scheme == "http" and parts.hostname not in {"127.0.0.1", "localhost", "::1"})
            or not publishable_key.startswith("sb_publishable_")
            or any(c.isspace() for c in publishable_key)
        ):
            raise RepositoryError("validation")
        self.base_url = project_url.rstrip("/")
        self.publishable_key = publishable_key
        self.context = context
        self._opener = owned_opener(_NoRedirect())

    def _request(self, method: str, path: str, *, params=None, body=None):
        try:
            encoded = None if body is None else json.dumps(body, allow_nan=False).encode()
        except (ValueError, TypeError):
            raise RepositoryError("validation") from None
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        request = urllib.request.Request(
            url,
            data=encoded,
            method=method,
            headers={
                "apikey": self.publishable_key,
                "Authorization": "Bearer " + self.context.access_token,
                "Content-Type": "application/json",
                "Prefer": "return=representation",
            },
        )
        try:
            with self._opener.open(request, timeout=TIMEOUT_SECONDS) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise RepositoryError("protocol")
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            # Never echo response details, URL, credentials, or hidden row contents.
            code = exc.code
            exc.close()
            category = {
                400: "validation",
                401: "authentication",
                403: "permission",
                404: "not_found",
                409: "conflict",
                422: "validation",
            }.get(code)
            raise RepositoryError(
                category or ("transient" if code == 429 or code >= 500 else "protocol")
            ) from None
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError):
            raise RepositoryError("transient") from None
        except (ValueError, UnicodeError):
            raise RepositoryError("protocol") from None

    def list_records(
        self,
        resource: str,
        *,
        page_size=50,
        offset=0,
        filters: dict | None = None,
        all_visible_nodes=False,
        descending=False,
        between: tuple[str | None, str | None] | None = None,
        search: str | None = None,
        node_id: UUID | None = None,
        address: str | None = None,
    ) -> Page:
        """Offset pagination ordered by immutable keys; concurrent inserts may shift pages.

        all_visible_nodes removes only the convenience node filter, and `node_id` names another
        node instead of this installation's. RLS still limits analysts to assigned nodes and
        permits Administrator observation, whatever the filter says.
        ``between`` bounds the resource's canonical UTC text column inclusively;
        ``search`` is a case-insensitive substring over fixed text columns;
        ``address`` (alert_detail only, release 0.8) keeps rows with that address at either end.
        """
        if (
            resource not in RESOURCES
            or type(page_size) is not int
            or not 1 <= page_size <= 100
            or type(offset) is not int
            or not 0 <= offset <= 1_000_000
            or (node_id is not None and not isinstance(node_id, UUID))
        ):
            raise RepositoryError("validation")
        key, scoped = RESOURCES[resource]
        order = ",".join(part + (".desc" if descending else ".asc") for part in key.split(","))
        params = {"select": "*", "order": order, "limit": page_size + 1, "offset": offset}
        if scoped and not all_visible_nodes:
            params["node_id"] = "eq." + str(node_id or self.context.node_id)
        for name, value in (filters or {}).items():
            if name not in FILTERS:
                raise RepositoryError("validation")
            if value is None and name == "direction":
                params[name] = "is.null"  # release 0.8: alerts recorded without a direction
                continue
            if isinstance(value, (list, tuple)):
                if (
                    name not in ID_FILTERS
                    or not 1 <= len(value) <= 100
                    or any(type(item) is not int or not 0 < item <= MAX_BIGINT for item in value)
                ):
                    raise RepositoryError("validation")
                params[name] = "in.(" + ",".join(str(item) for item in value) + ")"
                continue
            if not isinstance(value, (str, int, bool)):
                raise RepositoryError("validation")
            params[name] = (
                "eq." + str(value).lower() if isinstance(value, bool) else "eq." + str(value)
            )
        if between is not None:
            column = RANGE_COLUMNS.get(resource)
            lower, upper = between
            if column is None or any(
                bound is not None and not _TIMESTAMP.fullmatch(str(bound))
                for bound in (lower, upper)
            ):
                raise RepositoryError("validation")
            # Quoted: ":" is reserved inside PostgREST logic trees.
            bounds = [f'{column}.gte."{lower}"'] if lower else []
            bounds += [f'{column}.lte."{upper}"'] if upper else []
            if bounds:
                params["and"] = "(" + ",".join(bounds) + ")"
        if search:
            columns = SEARCH_COLUMNS.get(resource)
            if (
                columns is None
                or not isinstance(search, str)
                or len(search) > 100
                or any(ord(character) < 32 for character in search)
            ):
                raise RepositoryError("validation")
            # PostgREST quoted value: only backslash and double quote need escaping.
            quoted = '"*' + search.replace("\\", "\\\\").replace('"', '\\"') + '*"'
            params["or"] = "(" + ",".join(f"{column}.ilike.{quoted}" for column in columns) + ")"
        if address is not None:
            parsed = parse_address(address)
            if resource != "alert_detail" or parsed is None or "or" in params:
                raise RepositoryError("validation")
            # Quoted: IPv6 colons are reserved inside PostgREST logic trees.
            params["or"] = f'(source_ip.eq."{parsed}",destination_ip.eq."{parsed}")'
        rows = self._request("GET", "/rest/v1/" + resource, params=params)
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise RepositoryError("protocol")
        return Page(tuple(rows[:page_size]), offset + page_size if len(rows) > page_size else None)

    def store_flows(self, events: list[dict]) -> tuple[FlowReceipt, ...]:
        if not isinstance(events, list) or not 1 <= len(events) <= 50:
            raise RepositoryError("validation")
        expected = []
        for event in events:
            try:
                expected.append(UUID(event["event_uuid"]))
                if len(json.dumps(event, allow_nan=False).encode()) > 65536:
                    raise ValueError
            except (ValueError, TypeError, KeyError):
                raise RepositoryError("validation") from None
        data = self._request(
            "POST",
            "/rest/v1/rpc/store_flow_batch",
            body={
                "p_node_id": str(self.context.node_id),
                "p_profile_id": self.context.profile_id,
                "p_events": events,
            },
        )
        try:
            if not isinstance(data, list) or len(data) != len(expected):
                raise ValueError
            receipts = []
            for event_id, row in zip(expected, data):
                if UUID(row["event_uuid"]) != event_id or row["persistence"] != "committed":
                    raise ValueError
                if type(row["replayed"]) is not bool:
                    raise ValueError
                ids = [int(row[key]) for key in ("traffic_id", "prediction_id", "audit_log_id")]
                alert = int(row["alert_id"]) if row["alert_id"] is not None else None
                if any(
                    not 0 < value <= MAX_BIGINT
                    for value in ids + ([] if alert is None else [alert])
                ):
                    raise ValueError
                receipts.append(
                    FlowReceipt(event_id, ids[0], ids[1], alert, ids[2], row["replayed"])
                )
            return tuple(receipts)
        except (KeyError, ValueError, TypeError, AttributeError):
            raise RepositoryError("protocol") from None

    def insert_record(self, resource: str, values: dict):
        if resource not in INSERTS or not values or set(values) - INSERTS[resource]:
            raise RepositoryError("validation")
        owner = "profile_id" if resource == "system_log" else "owner_profile_id"
        return self._request(
            "POST",
            "/rest/v1/" + resource,
            body={**values, "node_id": str(self.context.node_id), owner: self.context.profile_id},
        )

    def update_record(self, resource: str, record_id: int, values: dict):
        if (
            resource not in UPDATES
            or type(record_id) is not int
            or not 0 < record_id <= MAX_BIGINT
            or not values
            or set(values) - UPDATES[resource]
        ):
            raise RepositoryError("validation")
        result = self._request(
            "PATCH",
            "/rest/v1/" + resource,
            params={
                RESOURCES[resource][0]: "eq." + str(record_id),
                "node_id": "eq." + str(self.context.node_id),
            },
            body=values,
        )
        if result == []:
            raise RepositoryError("not_found")  # Hidden and absent records stay indistinguishable.
        return result

    def attack_scores_supported(self) -> bool:
        """Whether the database stores attack scores (the Stage 6A.3 migration is applied).

        A database without the columns refuses the select. It would also refuse an upload that
        carries scores, permanently, so the client leaves them out instead.
        """
        try:
            self._request("GET", "/rest/v1/prediction",
                          params={"select": "attack_probability", "limit": 0})
        except RepositoryError as error:
            if error.category == "validation":
                return False
            raise
        return True

    def attack_types_supported(self) -> bool:
        """Whether the database stores attack types (the release 0.7 migration is applied).

        A database without the columns refuses the select. It would also refuse an upload that
        carries types, permanently, so the client leaves them out instead.
        """
        try:
            self._request("GET", "/rest/v1/prediction",
                          params={"select": "attack_type", "limit": 0})
        except RepositoryError as error:
            if error.category == "validation":
                return False
            raise
        return True

    def directions_supported(self) -> bool:
        """Whether the database stores each flow's direction (the release 0.8 migration).

        A database without the column refuses the select, and would refuse an upload carrying a
        direction permanently, so the client leaves it out and the 0.8 pages say so instead.
        """
        try:
            self._request("GET", "/rest/v1/network_traffic",
                          params={"select": "direction", "limit": 0})
        except RepositoryError as error:
            if error.category == "validation":
                return False
            raise
        return True

    def port_scan_policy_supported(self) -> bool:
        """Whether the database takes the port-scan check's type (the release 0.9 migration).

        A database without the migration has no such function, and would refuse an upload
        carrying the port-scan type permanently, so the client sends the model's own instead.
        """
        try:
            return self.rpc("port_scan_policy_supported", {}) is True
        except RepositoryError as error:
            if error.category in ("not_found", "validation"):
                return False
            raise

    def home_chatter_supported(self) -> bool:
        """Whether the database can split chatter from the other alerts (the release 0.10
        migration). A database without it has no such function and refuses ``p_chatter``, so the
        client leaves the filter out there and the pages stay as release 0.9 showed them."""
        try:
            return self.rpc("home_chatter_supported", {}) is True
        except RepositoryError as error:
            if error.category in ("not_found", "validation"):
                return False
            raise

    @staticmethod
    def _rows(data) -> list[dict]:
        if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
            raise RepositoryError("protocol")
        return data

    def address_summary(self, node_id: UUID | None, since: str | None = None,
                        address: str | None = None, order="attacks", limit=50, offset=0):
        """What each remote address did, per computer (release 0.8); ``node_id`` None = all."""
        parsed = None if address is None else parse_address(address)
        if (
            (node_id is not None and not isinstance(node_id, UUID))
            or (since is not None and not _TIMESTAMP.fullmatch(str(since)))
            or (address is not None and parsed is None)
            or order not in ADDRESS_ORDERS
            or type(limit) is not int or not 1 <= limit <= 100
            or type(offset) is not int or not 0 <= offset <= 1_000_000
        ):
            raise RepositoryError("validation")
        return self._rows(self.rpc("address_summary", {
            "p_node_id": None if node_id is None else str(node_id), "p_since": since,
            "p_address": None if parsed is None else str(parsed), "p_order": order,
            "p_limit": limit, "p_offset": offset}))

    def alert_incidents(self, node_id: UUID | None, date_from=None, date_to=None, status=None,
                        attack_type=None, direction=None, limit=50, offset=0, chatter=None):
        """Alerts grouped per address into incidents split by quiet gaps (release 0.8).

        ``chatter`` (release 0.10): None = every alert, False = no chatter, True = chatter only.
        None sends no filter at all, so a database without the 0.10 update still answers.
        """
        if (
            (node_id is not None and not isinstance(node_id, UUID))
            or any(value is not None and not _TIMESTAMP.fullmatch(str(value))
                   for value in (date_from, date_to))
            or (status is not None and not isinstance(status, str))
            or (attack_type is not None and (not isinstance(attack_type, str)
                                             or len(attack_type) > 40))
            or direction not in (None, "incoming", "outgoing")
            or type(limit) is not int or not 1 <= limit <= 100
            or type(offset) is not int or not 0 <= offset <= 1_000_000
            or not (chatter is None or isinstance(chatter, bool))
        ):
            raise RepositoryError("validation")
        body = {
            "p_node_id": None if node_id is None else str(node_id), "p_from": date_from,
            "p_to": date_to, "p_status": status, "p_type": attack_type,
            "p_direction": direction, "p_limit": limit, "p_offset": offset}
        if chatter is not None:
            body["p_chatter"] = chatter
        return self._rows(self.rpc("alert_incidents", body))

    def set_incident_status(self, address: str, direction: str, first: str, last: str,
                            status: str, chatter=None) -> int:
        """Review every alert of one incident on this installation; how many changed.
        ``chatter`` chooses which alerts change, as for alert_incidents."""
        parsed = parse_address(address)
        if (
            parsed is None or direction not in ("incoming", "outgoing")
            or not all(isinstance(value, str) and _TIMESTAMP.fullmatch(value)
                       for value in (first, last))
            or first > last or not isinstance(status, str)
            or not (chatter is None or isinstance(chatter, bool))
        ):
            raise RepositoryError("validation")
        body: dict[str, object] = {
            "p_node_id": str(self.context.node_id), "p_address": str(parsed),
            "p_direction": direction, "p_first": first, "p_last": last, "p_status": status}
        if chatter is not None:
            body["p_chatter"] = chatter
        changed = self.rpc("set_incident_status", body)
        if type(changed) is not int or changed < 0:
            raise RepositoryError("protocol")
        return changed

    def report_node_health(self, health: dict):
        """Report this installation's health; the server records its own receipt time (6B.2)."""
        return self.rpc("report_node_health",
                        {"p_node_id": str(self.context.node_id), "p_health": health})

    def retention_preview(self, operational_days=30, report_days=90):
        """What a cleanup would remove and keep now, and how full the database is (6B.3)."""
        return self.rpc("retention_preview", {"p_operational_days": operational_days,
                                              "p_report_days": report_days})

    def retention_apply(self, request_id: UUID, batch_size=500, operational_days=30,
                        report_days=90):
        """Remove one bounded batch of expired records; a repeated request replays (6B.3)."""
        return self.rpc("retention_apply", {
            "p_request_id": str(request_id), "p_batch_size": batch_size,
            "p_operational_days": operational_days, "p_report_days": report_days})

    def rpc(self, name: str, body: dict):
        if not isinstance(name, str) or not _RPC_NAME.fullmatch(name) or not isinstance(body, dict):
            raise RepositoryError("validation")
        return self._request("POST", "/rest/v1/rpc/" + name, body=body)

    def node_access(self) -> bool:
        """Current protected membership check for this installation (never cached here)."""
        return self.rpc("current_node_access", {"p_node_id": str(self.context.node_id)}) is True

    def open_capture(self, capture_uuid: UUID, deployment_id: int, source: str, bpf_filter=""):
        data = self.rpc(
            "open_cloud_capture",
            {
                "p_capture_uuid": str(capture_uuid),
                "p_node_id": str(self.context.node_id),
                "p_profile_id": self.context.profile_id,
                "p_deployment_id": deployment_id,
                "p_source": source,
                "p_filter": bpf_filter or "",
            },
        )
        try:
            if not isinstance(data, dict):
                raise TypeError
            capture_id = int(data["capture_id"])
            if not 0 < capture_id <= MAX_BIGINT:
                raise ValueError
            return capture_id
        except (KeyError, TypeError, ValueError):
            raise RepositoryError("protocol") from None

    def finalize_capture(self, capture_id: int, values: dict):
        if type(capture_id) is not int or not 0 < capture_id <= MAX_BIGINT:
            raise RepositoryError("validation")
        return self.rpc("finalize_cloud_capture", {"p_capture_id": capture_id, "p_values": values})

    def create_report(self, request_id: UUID, alert_ids: list[int]):
        if (
            not isinstance(request_id, UUID)
            or not isinstance(alert_ids, list)
            or not 1 <= len(alert_ids) <= 250
            or any(type(value) is not int or not 0 < value <= MAX_BIGINT for value in alert_ids)
        ):
            raise RepositoryError("validation")
        data = self.rpc(
            "create_operational_report",
            {
                "p_node_id": str(self.context.node_id),
                "p_profile_id": self.context.profile_id,
                "p_request_id": str(request_id),
                "p_alert_ids": alert_ids,
            },
        )
        try:
            if not isinstance(data, dict):
                raise TypeError
            return int(data["report_id"]), bool(data["replayed"])
        except (KeyError, TypeError, ValueError):
            raise RepositoryError("protocol") from None

    def log_filter_options(self):
        data = self.rpc("system_log_filter_options", {"p_node_id": str(self.context.node_id)})
        if not isinstance(data, dict):
            raise RepositoryError("protocol")
        return {
            key: [str(value) for value in data.get(key) or [] if value is not None][:200]
            for key in ("modules", "statuses", "models")
        }

    def enroll(self, display_name: str, hostname_hint: str | None = None):
        return self._request(
            "POST",
            "/rest/v1/rpc/request_enrollment",
            body={
                "p_node_id": str(self.context.node_id),
                "p_display_name": display_name,
                "p_hostname_hint": hostname_hint,
            },
        )

    def administer(self, request_id: UUID, command: dict):
        if not isinstance(request_id, UUID) or "request_id" in command:
            raise RepositoryError("validation")
        return self._request(
            "POST", "/functions/v1/account_admin", body={"request_id": str(request_id), **command}
        )

    def statistics(self):
        return self.rpc("detection_statistics", {"p_node_id": str(self.context.node_id)})

    def traffic_sources(self):
        return self.rpc("traffic_source_counts", {"p_node_id": str(self.context.node_id)})
