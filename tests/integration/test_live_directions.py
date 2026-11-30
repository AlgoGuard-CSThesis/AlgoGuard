"""Release 0.8 (TC4-27): live capture of this PC's own traffic, with each flow's direction.

Opt-in, because it captures this computer's real traffic for a few minutes and opens a few
public web sites (Npcap is needed; an administrator terminal only if Npcap was installed for
administrators only):

    set RUN_LIVE_DIRECTIONS=1
    set LIVE_DIRECTIONS_SECONDS=240              (optional; how long the test browses)
    set LIVE_DIRECTIONS_REPORT=<file>            (optional; counts only)
    set CLEAN_INSTALL_MODEL=<model .joblib>      (optional; a real model)
    pytest -m integration tests\\integration\\test_live_directions.py

A cloud app with an approved installation captures on the adapter that carries the route to the
internet and saves every flow, while the test opens web sites over new connections whose local
port it notes. It passes when every flow has a direction, every connection the test opened is
outgoing to the internet, no flow from a web server's port to a temporary port here counts as
incoming (DEF-41, release 0.8.1), no flow starts from a multicast or broadcast address (DEF-42),
every stored flow carries its direction into the local stack,
and Alerts, Addresses and an address seen live answer, with Block offered for that address. The
report keeps counts only: addresses seen on a real network are not test evidence.
"""

import json
import os
import socket
import ssl
import threading
import time
from collections import Counter
from pathlib import Path

import pytest

from services import network_side
from services.network_side import this_pc_addresses
from services.traffic_source_service import default_capture_interface, live_capture_available
from tests.cloud_support import post_json, wait_for
from tests.integration.app_fixtures import make_account, publish_fixture_model, sign_in, start_app

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("RUN_LIVE_DIRECTIONS") != "1",
                       reason="set RUN_LIVE_DIRECTIONS=1 to capture this PC's own traffic"),
]
SITES = ("www.wikipedia.org", "www.python.org", "github.com", "www.mozilla.org",
         "www.cloudflare.com", "www.debian.org")
DIRECTIONS = {"incoming", "outgoing", "passing"}


def visit(host):
    """One HTTPS request over a new IPv4 connection: (local address, local port, remote)."""
    remote = str(socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0])
    with socket.create_connection((remote, 443), timeout=10) as raw:
        local = raw.getsockname()
        with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
                        "User-Agent: AlgoGuard-release-check\r\n\r\n".encode())
            while tls.recv(65536):
                pass
    return str(local[0]), int(local[1]), remote


def browse(seconds, opened, failures, stop):
    deadline = time.monotonic() + seconds
    index = 0
    while time.monotonic() < deadline and not stop.is_set():
        try:
            opened.append(visit(SITES[index % len(SITES)]))
        except OSError as error:
            failures.append(type(error).__name__)
        index += 1
        stop.wait(4)


def port(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def side(event):
    return f"{event['direction']} / {event['place']}"


def capturing(client):
    """True once the capture runs; fails at once with the app's own message if it cannot."""
    session = client.get("/monitor/status").get_json()["session"]
    assert session and session["state"] in ("starting", "running"), session
    return session["state"] == "running"


def test_live_capture_gives_every_flow_its_direction(cloud, local_stack, local_http, tmp_path,
                                                     request):
    available, reason = live_capture_available()
    interface = default_capture_interface() if available else None
    if not interface:
        pytest.skip(reason or "no adapter carries the route to the internet")
    analyst = make_account(cloud, local_stack, local_http, "live_analyst")
    model_path = os.environ.get("CLEAN_INSTALL_MODEL")
    artifact = (Path(model_path).read_bytes() if model_path
                else request.getfixturevalue("stacking_artifact_bytes"))
    manifest = publish_fixture_model(cloud, local_stack, tmp_path, artifact)
    running = start_app(cloud, local_stack, tmp_path / "state", [analyst])
    seconds = int(os.environ.get("LIVE_DIRECTIONS_SECONDS", "240"))
    events, opened, failures = {}, [], []
    stop = threading.Event()
    try:
        client = sign_in(running.app, analyst)
        started = post_json(client, "/monitor/start", {
            "source_type": "live", "interface": interface, "persist": "all"})
        assert started.status_code == 200, started.get_json()
        wait_for(lambda: capturing(client), timeout=300, interval=1)
        browser = threading.Thread(target=browse, args=(seconds, opened, failures, stop),
                                   daemon=True)
        browser.start()
        since, deadline = 0, time.monotonic() + seconds + 30  # the last flows end and are scored
        while time.monotonic() < deadline:
            data = client.get(f"/monitor/status?since={since}").get_json()
            assert data["session"]["state"] == "running", data["session"]
            for event in data["events"]:
                events[event["seq"]] = event
            since = data["last_seq"]
            time.sleep(1)
        stop.set()
        browser.join(20)
        data = client.get(f"/monitor/status?since={since}").get_json()
        for event in data["events"]:
            events[event["seq"]] = event
        session = post_json(client, "/monitor/stop").get_json()["session"]
        flows = list(events.values())
        # Saved flows: everything handed to the outbox (a refusal by the cloud would show as
        # fewer stored rows than this).
        persisted = sum(1 for event in flows
                        if event["persistence"] not in ("session_only", "dropped", "rejected"))

        def stored():
            rows = cloud["sql"]("select direction, count(*) from public.network_traffic "
                                "where node_id=%s group by 1", (running.node,))
            return {way: count for way, count in rows}

        try:
            wait_for(lambda: sum(stored().values()) >= persisted, timeout=180, interval=2)
        except AssertionError:
            pass  # reported and asserted below
        stored_by_direction = stored()
        pages = {path: client.get(path).status_code for path in
                 ("/alerts", "/alerts?view=list&direction=all", "/addresses",
                  "/addresses?period=30&order=recent")}
        mine = {(local, number): remote for local, number, remote in opened}

        def connection(event):
            """The noted local end of the test's connection a flow belongs to: TCP between that
            end and its site's port 443, whichever side the record starts from. Matching the
            local port alone also caught another flow that reused the port number (DEF-43)."""
            if str(event["proto"]) != "tcp":
                return None
            ends = {(event["source_ip"], port(event["source_port"])),
                    (event["destination_ip"], port(event["destination_port"]))}
            for end in ends:
                if end in mine and (mine[end], 443) in ends:
                    return end
            return None

        matched = [event for event in flows if connection(event)]
        on_a_test_port = [event for event in flows if not connection(event) and (
            (event["source_ip"], port(event["source_port"])) in mine
            or (event["destination_ip"], port(event["destination_port"])) in mine)]
        right = [event for event in matched
                 if event["direction"] == "outgoing" and event["place"] == "internet"
                 and (end := connection(event)) is not None
                 and event["remote_ip"] == mine[end]]
        otherwise = [event for event in matched if not any(event is item for item in right)]
        site = right[0]["remote_ip"] if right else None
        address_page = client.get(f"/addresses/{site}") if site else None
        address_html = address_page.get_data(as_text=True) if address_page else ""
        block_offered = ('action="/blocked"' in address_html
                         and f'name="address" value="{site}"' in address_html)
    finally:
        stop.set()
        running.services.close()
        local_http.delete(local_stack["api_url"] + "/storage/v1/object/models/"
                          + manifest["object_path"], headers=cloud["maintenance"])

    attacks = [event for event in flows if event["prediction"] == "Attack"]
    # Incoming from the internet is rare behind a home router. Release 0.8.0 counted a connection
    # this PC started so when a record began with the other side's packet (open before the
    # capture, or resumed after a quiet spell): a web server's port on the other side and a
    # temporary port on this PC (DEF-41). From 0.8.1 every record keeps its connection's starter.
    from_internet = [event for event in flows
                     if event["direction"] == "incoming" and event["place"] == "internet"]
    # A multicast or broadcast address only receives, so no flow may start from one; between
    # two other devices is rare on Wi-Fi, where only group traffic of other devices is seen.
    broadcasts = network_side.broadcast_addresses()

    def is_group(address):
        parsed = network_side.parse(address)
        return parsed is not None and (parsed.is_multicast or str(parsed) in broadcasts
                                       or parsed == network_side.LIMITED_BROADCAST)

    from_a_group = [event for event in flows if is_group(event["source_ip"])]
    passing = [event for event in flows if event["direction"] == "passing"]
    report = {
        "seconds_browsing": seconds,
        "session_state": session["state"],
        "flows": len(flows),
        "by_direction": dict(Counter(str(event["direction"]) for event in flows)),
        "by_place": dict(Counter(str(event["place"]) for event in flows)),
        "by_direction_and_place": dict(Counter(side(event) for event in flows)),
        "incoming_from_the_internet": {
            "flows": len(from_internet),
            "by_protocol": dict(Counter(str(event["proto"]) for event in from_internet)),
            "by_end_reason": dict(Counter(str(event["end_reason"]) for event in from_internet)),
            "from_a_web_port_to_a_temporary_port_here": sum(
                1 for event in from_internet
                if port(event["source_port"]) in (80, 443)
                and (port(event["destination_port"]) or 0) >= 49152),
            "to_a_service_port_here_below_1024": sum(
                1 for event in from_internet if (port(event["destination_port"]) or 65535) < 1024),
        },
        "flows_from_a_group_address": len(from_a_group),
        "between_other_devices": {
            "flows": len(passing),
            "by_protocol": dict(Counter(str(event["proto"]) for event in passing)),
            "to_a_group_address": sum(1 for event in passing if is_group(event["destination_ip"])),
        },
        "this_pc_addresses": len(this_pc_addresses()),
        "this_pc_broadcast_addresses": len(broadcasts),
        "alerts": len(attacks),
        "alerts_by_direction": dict(Counter(str(event["direction"]) for event in attacks)),
        "alerts_by_direction_and_place": dict(Counter(side(event) for event in attacks)),
        "alerts_by_type": dict(Counter(str(event.get("attack_type")) for event in attacks)),
        "connections_opened": len(opened),
        "connection_failures": dict(Counter(failures)),
        "connections_found_in_capture": len(matched),
        "found_outgoing_to_the_internet": len(right),
        "found_otherwise": dict(Counter(side(event) for event in otherwise)),
        "other_flows_on_a_test_connection_port": {
            "flows": len(on_a_test_port),
            "by_protocol": dict(Counter(str(event["proto"]) for event in on_a_test_port)),
            "by_direction_and_place": dict(Counter(side(event) for event in on_a_test_port)),
        },
        "saved": persisted,
        "upload_states_when_seen": dict(Counter(str(event["persistence"]) for event in flows)),
        "stored_by_direction": {str(way): count for way, count in stored_by_direction.items()},
        "pages": pages,
        "address_page": address_page.status_code if address_page else None,
        "block_offered_for_a_live_internet_address": block_offered,
    }
    if os.environ.get("LIVE_DIRECTIONS_REPORT"):
        target = Path(os.environ["LIVE_DIRECTIONS_REPORT"])
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    assert flows, "the capture saw no flows"
    assert set(report["by_direction"]) <= DIRECTIONS, report["by_direction"]
    assert len(opened) >= 10 and len(matched) >= len(opened) // 2, report
    assert len(right) == len(matched), report
    own_seen_from_server = report["incoming_from_the_internet"][
        "from_a_web_port_to_a_temporary_port_here"]
    assert own_seen_from_server == 0, report  # DEF-41
    assert not from_a_group, report  # a group never starts a flow (DEF-41's fix, DEF-42)
    assert None not in stored_by_direction and set(stored_by_direction) <= DIRECTIONS, report
    assert sum(stored_by_direction.values()) == persisted, report
    assert all(status == 200 for status in pages.values()), pages
    assert report["address_page"] == 200 and block_offered, report
