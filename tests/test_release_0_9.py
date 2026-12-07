"""Release 0.9: AlgoGuard's port-scan check in the cloud application (DEF-52; spec 2026-12-06
part 1). The detector itself is tested in tests/test_scan_detector.py.

Against the offline fake Supabase service (tests/fake_supabase.py), like tests/test_release_0_8.py;
the integration lane checks the same contract against the real stack.
"""

import html
import re
from functools import partial
from pathlib import Path

import pytest

import cloud_monitor
from cloud_monitor import flow_event, port_scan_supported
from cloud_repository import CloudRepository, RepositoryError, UserNodeContext
from config import get_config
from services.alert_policy import severity_for_confidence
from services.attack_types import TYPE_FIELDS, TYPE_POLICY, TYPE_SCORES
from services.scan_detector import SCAN_POLICY, ScanHit, mark_scan, scan_description
from tests.cloud_support import ANALYST, monitor_until, post_json, signed_in, wait_for
from tests.fake_supabase import _type_matches_policy

DEPLOYMENT = {"model_id": 1, "deployment_id": 1, "model_name": "Stacking Ensemble"}
PHONE, PC = "192.168.1.206", "192.168.1.217"
HIT = ScanHit(PHONE, PC, 25)
NORMAL = {"prediction": "Normal", "confidence": 97.0, "latency_ms": 2.0,
          "attack_probability": 0.05, "attack_score_band": "Low",
          "score_band_policy": "attack-score-bands-v1"}
ATTACK = {"prediction": "Attack", "confidence": 88.0, "latency_ms": 2.0,
          "attack_probability": 0.88, "attack_score_band": "High",
          "score_band_policy": "attack-score-bands-v1",
          "attack_type": "Unclear", "attack_type_guess_1": "Exploits", "attack_type_p1": 0.44,
          "attack_type_guess_2": "DoS", "attack_type_p2": 0.31, "attack_type_policy": TYPE_POLICY,
          TYPE_SCORES: [["Exploits", 0.44], ["DoS", 0.31]]}
ENDPOINTS = {"source_ip": PHONE, "destination_ip": PC, "source_port": 50123,
             "destination_port": 445, "protocol": "tcp"}


@pytest.fixture(autouse=True)
def fresh_support_checks():
    cloud_monitor._DIRECTION_SUPPORT.clear()
    cloud_monitor._SCAN_SUPPORT.clear()
    yield
    cloud_monitor._DIRECTION_SUPPORT.clear()
    cloud_monitor._SCAN_SUPPORT.clear()


def _event(result, **options):
    return flow_event(DEPLOYMENT, result, {"dur": 0.0}, "live_capture", 7, ENDPOINTS,
                      include_types=True, **options)


# -- what a hit uploads (spec 2.2 and 2.3) -------------------------------------------------------


def test_a_scan_the_model_missed_uploads_as_reconnaissance_with_no_estimates():
    event = _event(mark_scan(NORMAL, HIT), include_scan_policy=True)
    prediction = event["prediction"]
    assert prediction["predicted_label"] == "Attack" and prediction["confidence_score"] == 100.0
    assert prediction["attack_probability"] == 0.05 and prediction["attack_score_band"] == "Low"
    assert {key: prediction[key] for key in TYPE_FIELDS} == {
        "attack_type": "Reconnaissance", "attack_type_guess_1": None, "attack_type_p1": None,
        "attack_type_guess_2": None, "attack_type_p2": None, "attack_type_policy": SCAN_POLICY}
    assert event["alert"] == {"severity_level": "Medium", "alert_status": "Open",
                              "description": scan_description(HIT)}
    assert _type_matches_policy(prediction)


def test_a_scan_the_model_flagged_keeps_the_type_models_guesses():
    prediction = _event(mark_scan(ATTACK, HIT), include_scan_policy=True)["prediction"]
    assert prediction["attack_type"] == "Reconnaissance"
    assert prediction["attack_type_policy"] == SCAN_POLICY
    assert (prediction["attack_type_guess_1"], prediction["attack_type_p1"],
            prediction["attack_type_guess_2"], prediction["attack_type_p2"]) == (
        "Exploits", 0.44, "DoS", 0.31)
    assert _type_matches_policy(prediction)


def test_nothing_of_the_check_but_the_verdict_type_and_alert_is_uploaded():
    event = _event(mark_scan(ATTACK, HIT), include_scan_policy=True)
    text = repr(event)
    for key in ("found_by", "scan_ports", "model_attack_type", "alert_severity",
                "alert_description", TYPE_SCORES):
        assert key not in text, key


def test_an_older_cloud_gets_what_release_0_8_would_send():
    """A cloud without the 0.9 update refuses port-scan-v1 for good, so the client sends the
    model's own type (or none) and keeps the Attack verdict, the alert and its wording."""
    missed = _event(mark_scan(NORMAL, HIT), include_scan_policy=False)
    assert missed["prediction"]["predicted_label"] == "Attack"
    assert not any(key in missed["prediction"] for key in TYPE_FIELDS)
    assert missed["alert"]["severity_level"] == "Medium"
    assert missed["alert"]["description"] == scan_description(HIT)
    flagged = _event(mark_scan(ATTACK, HIT), include_scan_policy=False)["prediction"]
    assert {key: flagged[key] for key in TYPE_FIELDS} == {key: ATTACK[key] for key in TYPE_FIELDS}
    assert _type_matches_policy(missed["prediction"], port_scan=False)
    assert _type_matches_policy(flagged, port_scan=False)


def test_an_ordinary_flow_uploads_as_before():
    event = _event(ATTACK)
    assert {key: event["prediction"][key] for key in TYPE_FIELDS} == {
        key: ATTACK[key] for key in TYPE_FIELDS}
    assert event["alert"]["severity_level"] == severity_for_confidence(88.0)  # as in 0.8
    assert event["alert"]["description"] == (
        "Attack detected by Stacking Ensemble during live monitoring.")
    assert "alert" not in _event(NORMAL)


@pytest.mark.parametrize("change", [
    {"attack_type": "DoS"},
    {"predicted_label": "Normal"},
    {"attack_type_guess_1": "Exploits"},                       # a partial guess
    {"attack_type_guess_1": "Exploits", "attack_type_p1": 0.4,
     "attack_type_guess_2": "Exploits", "attack_type_p2": 0.3},  # the same guess twice
    {"attack_type_guess_1": "Exploits", "attack_type_p1": 0.3,
     "attack_type_guess_2": "DoS", "attack_type_p2": 0.4},     # second above first
    {"attack_type_policy": "port-scan-v2"},
])
def test_the_fake_cloud_refuses_what_the_database_refuses(change):
    prediction = {"predicted_label": "Attack", "attack_type": "Reconnaissance",
                  "attack_type_guess_1": None, "attack_type_p1": None,
                  "attack_type_guess_2": None, "attack_type_p2": None,
                  "attack_type_policy": SCAN_POLICY}
    assert _type_matches_policy(prediction)
    prediction.update(change)
    assert not _type_matches_policy(prediction)


# -- the cloud's support (spec 2.3) --------------------------------------------------------------


def _repo():
    from uuid import uuid4
    return CloudRepository("https://example.supabase.co", "sb_publishable_test",
                           UserNodeContext(uuid4(), 1, uuid4(), "private-token"))


def test_the_support_probe_asks_one_function_and_reads_a_missing_one_as_unsupported(monkeypatch):
    client = _repo()
    calls = []

    def answer(method, path, **kwargs):
        calls.append((method, path, kwargs.get("body")))
        return True

    monkeypatch.setattr(client, "_request", answer)
    assert client.port_scan_policy_supported() is True
    assert calls == [("POST", "/rest/v1/rpc/port_scan_policy_supported", {})]
    for category in ("not_found", "validation"):
        def refused(*args, category=category, **kwargs):
            raise RepositoryError(category)
        monkeypatch.setattr(client, "_request", refused)
        assert client.port_scan_policy_supported() is False

    def offline(*args, **kwargs):
        raise RepositoryError("transient")

    monkeypatch.setattr(client, "_request", offline)
    with pytest.raises(RepositoryError):
        client.port_scan_policy_supported()


class _Probe:
    base_url = "https://example.supabase.co"

    def __init__(self, answers):
        self.answers = list(answers)
        self.asked = 0

    def port_scan_policy_supported(self):
        self.asked += 1
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def write_scan_pcap(path, ports=30):
    """A phone probing ``ports`` ports of a PC (SYN, answered by RST), then two ordinary web
    sessions from another device, as packets."""
    scapy = pytest.importorskip("scapy.all")
    ether = partial(scapy.Ether, src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    packets, base = [], 1_765_029_705.0

    def add(at, payload):
        frame = ether() / payload
        frame.time = base + at
        packets.append(frame)

    for index in range(ports):
        port, at = 1 + index, index * 0.05
        add(at, scapy.IP(src=PHONE, dst=PC) / scapy.TCP(sport=40000 + index, dport=port,
                                                        flags="S"))
        add(at + 0.01, scapy.IP(src=PC, dst=PHONE) / scapy.TCP(sport=port, dport=40000 + index,
                                                               flags="RA"))
    for index in range(2):
        client, server, sport, start = "192.168.1.30", "203.0.113.7", 51000 + index, 5.0 + index
        for offset, src, dst, flags, size in (
                (0.00, client, server, "S", 0), (0.02, server, client, "SA", 0),
                (0.04, client, server, "A", 0), (0.06, client, server, "PA", 120),
                (0.10, server, client, "PA", 400), (0.14, client, server, "FA", 0),
                (0.16, server, client, "FA", 0), (0.18, client, server, "A", 0)):
            forward = src == client
            tcp = scapy.TCP(sport=sport if forward else 80, dport=80 if forward else sport,
                            flags=flags)
            add(start + offset, scapy.IP(src=src, dst=dst) / tcp / (b"x" * size))
    scapy.wrpcap(str(path), packets)
    return path


def _replay_scan(cloud):
    folder = Path(get_config().capture_folder)
    folder.mkdir(parents=True, exist_ok=True)
    write_scan_pcap(folder / "phone-scan.pcap")
    client = signed_in(cloud.app)
    response = post_json(client, "/monitor/start", {
        "source_type": "pcap", "capture_file": "phone-scan.pcap", "speed": "fast",
        "persist": "all"})
    assert response.status_code == 200, response.get_json()
    data = monitor_until(client, lambda data: data["session"]["state"] in ("completed", "error"),
                         timeout=60)
    assert data["session"]["state"] == "completed", data["session"].get("error_message")
    queued = data["session"]["totals"]["queued"]
    wait_for(lambda: len(_owned(cloud, "prediction")) >= queued, timeout=30)
    return data


def _owned(cloud, table):
    profile = cloud.fake.users[ANALYST[0]]["profile_id"]
    return [row for row in cloud.fake.rows(table) if row["owner_profile_id"] == profile]


def test_a_replayed_scan_is_caught_from_its_twentieth_port(typed_cloud):
    data = _replay_scan(typed_cloud)
    probes = [event for event in data["events"] if event["source_ip"] == PHONE]
    others = [event for event in data["events"] if event["source_ip"] != PHONE]
    assert len(probes) == 30 and len(others) == 2
    assert [event["found_by"] for event in probes] == [None] * 19 + ["port_scan"] * 11
    for event in probes[19:]:
        assert event["prediction"] == "Attack" and event["confidence"] == 100.0
        assert event["attack_type"] == "Reconnaissance"
    assert [event["scan_ports"] for event in probes[19:]] == list(range(20, 31))
    assert all(event["found_by"] is None for event in others)

    traffic = {row["traffic_id"]: row for row in _owned(typed_cloud, "network_traffic")}
    scans = [row for row in _owned(typed_cloud, "prediction")
             if row.get("attack_type_policy") == SCAN_POLICY]
    assert len(scans) == 11
    assert {traffic[row["traffic_id"]]["source_ip"] for row in scans} == {PHONE}
    assert all(row["predicted_label"] == "Attack" and row["attack_type"] == "Reconnaissance"
               for row in scans)
    alerts = {row["prediction_id"]: row for row in _owned(typed_cloud, "alert")}
    for row in scans:
        alert = alerts[row["prediction_id"]]
        assert alert["severity_level"] == "Medium"
        assert alert["description"].startswith(f"Port scan: {PHONE} tried ")
        assert alert["description"].endswith(f" ports of {PC} within 60 s "
                                             "(AlgoGuard's port-scan check).")
    assert not [row for row in typed_cloud.fake.rows("ingest_event") if row.get("rejected")]


def test_an_older_cloud_takes_every_flow_of_a_scan(typed_cloud):
    typed_cloud.fake.port_scan = False
    _replay_scan(typed_cloud)
    predictions = _owned(typed_cloud, "prediction")
    assert len(predictions) == 32
    assert not any(row.get("attack_type_policy") == SCAN_POLICY for row in predictions)
    medium = [row for row in _owned(typed_cloud, "alert")
              if row["description"].startswith("Port scan: ")]
    assert len(medium) == 11 and {row["severity_level"] for row in medium} == {"Medium"}
    assert not [row for row in typed_cloud.fake.rows("ingest_event") if row.get("rejected")]


def test_a_sample_replay_never_reports_a_scan(typed_cloud):
    client = signed_in(typed_cloud.app)
    post_json(client, "/monitor/start", {"source_type": "csv", "speed": "fast", "persist": "all"})
    # The same 60 s as the scan replays above, and an error ends the wait with its message (DEF-55).
    data = monitor_until(client, lambda data: data["session"]["totals"]["flows"] >= 40
                         or data["session"]["state"] in ("completed", "error"), timeout=60)
    post_json(client, "/monitor/stop")
    assert data["session"]["state"] != "error", data["session"].get("error_message")
    assert data["session"]["totals"]["flows"] >= 40
    assert all(event["found_by"] is None for event in data["events"])


# -- pages (spec 2.5) ----------------------------------------------------------------------------


def _label(item):
    from jinja2 import Environment, FileSystemLoader
    templates = Path(__file__).resolve().parents[1] / "templates"
    module = Environment(loader=FileSystemLoader(str(templates))).get_template(
        "_attack_type.html").module
    label = getattr(module, "attack_type_label")  # a Jinja macro, unknown to the type checker
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", str(label(item))))).strip()


def test_a_saved_scan_reads_reconnaissance_port_scan_without_an_estimate():
    scan = {"attack_type": "Reconnaissance", "attack_type_policy": SCAN_POLICY,
            "attack_type_guess_1": None, "attack_type_p1": None}
    assert _label(scan) == "Reconnaissance (port scan)"
    flagged = {**scan, "attack_type_guess_1": "Exploits", "attack_type_p1": 0.64,
               "attack_type_guess_2": "DoS", "attack_type_p2": 0.19}
    assert _label(flagged) == "Reconnaissance (port scan)"
    assert _label({"attack_type": "Exploits", "attack_type_p1": 0.64,
                   "attack_type_policy": TYPE_POLICY}) == "Exploits · 64%"
    assert _label({"attack_type": "Reconnaissance", "attack_type_p1": 0.81,
                   "attack_type_policy": TYPE_POLICY}) == "Reconnaissance · 81%"
    assert _label({"attack_type": None}) == "—"


def test_the_alerts_page_shows_a_scan_and_its_description(cloud):
    profile = cloud.fake.users[ANALYST[0]]["profile_id"]
    stamp = "2026-12-06 14:02:03"
    traffic = cloud.fake.insert("network_traffic", {
        "node_id": cloud.node, "owner_profile_id": profile, "capture_id": None,
        "timestamp": stamp, "source_ip": PHONE, "destination_ip": PC, "source_port": 40019,
        "destination_port": 15, "protocol": "tcp", "dataset_source": "live_capture",
        "direction": "incoming", "feature_payload": "{}"})
    prediction = cloud.fake.insert("prediction", {
        "node_id": cloud.node, "owner_profile_id": profile, "traffic_id": traffic["traffic_id"],
        "model_id": 1, "deployment_id": 1, "model_name": "Stacking Ensemble",
        "predicted_label": "Attack", "confidence_score": 100.0, "latency_ms": 1.0,
        "prediction_timestamp": stamp, "attack_probability": 0.05, "attack_score_band": "Low",
        "score_band_policy": "attack-score-bands-v1", "attack_type": "Reconnaissance",
        "attack_type_guess_1": None, "attack_type_p1": None, "attack_type_guess_2": None,
        "attack_type_p2": None, "attack_type_policy": SCAN_POLICY})
    cloud.fake.insert("alert", {
        "node_id": cloud.node, "owner_profile_id": profile,
        "prediction_id": prediction["prediction_id"], "severity_level": "Medium",
        "alert_status": "Open", "detected_at": stamp, "description": scan_description(
            ScanHit(PHONE, PC, 20))})
    page = signed_in(cloud.app).get("/alerts?view=list").get_data(as_text=True)
    text = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page)))
    assert "Reconnaissance (port scan)" in text
    assert "Reconnaissance · 0%" not in text
    assert "Port scan: 192.168.1.206 tried 20 ports of 192.168.1.217 within 60 s" in text


def test_support_is_cached_once_confirmed_and_asked_again_later_otherwise(monkeypatch):
    repo = _Probe([RepositoryError("transient"), False, True])
    assert port_scan_supported(repo) is False  # unreachable: not cached
    assert port_scan_supported(repo) is False  # refused: cached for a while
    assert port_scan_supported(repo) is False and repo.asked == 2
    clock = cloud_monitor.time.monotonic() + cloud_monitor.SCORE_SUPPORT_RECHECK_SECONDS + 1
    monkeypatch.setattr(cloud_monitor.time, "monotonic", lambda: clock)
    assert port_scan_supported(repo) is True and repo.asked == 3
    assert port_scan_supported(repo) is True and repo.asked == 3
