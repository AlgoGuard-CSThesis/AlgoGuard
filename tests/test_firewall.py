"""Blocking an address in Windows Firewall, only when a person presses Block (release 0.8, spec 7).

Every test uses a fake PowerShell, so no test ever changes this PC's firewall.
"""

import base64
import json
import re

import pytest

from services.firewall import ELEVATION_DECLINED, RULE_GROUP, Firewall

LOCAL = frozenset({"192.168.1.23", "192.168.1.255"})
PROTECTED = {"gateways": ["192.168.1.1", "fe80::1"], "dns": ["192.168.1.1", "1.1.1.1"]}


def grab(pattern, text):
    match = re.search(pattern, text)
    assert match is not None, f"{pattern!r} not in {text!r}"
    return match.group(1)


def decoded(wrapper):
    """The script the RunAs wrapper runs elevated."""
    return base64.b64decode(grab(r"'-EncodedCommand','([A-Za-z0-9+/=]+)'", wrapper)).decode(
        "utf-16-le")


class FakePowerShell:
    """Records each script and answers like PowerShell would."""

    def __init__(self, rules=None, protected=None, block_code=0):
        self.rules = list(rules or [])
        self.protected = protected or PROTECTED
        self.block_code = block_code
        self.scripts = []

    def __call__(self, script, timeout):
        self.scripts.append(script)
        inner = script
        match = re.search(r"'-EncodedCommand','([A-Za-z0-9+/=]+)'", script)
        if match:  # the RunAs wrapper: what runs elevated is the encoded script
            if self.block_code == ELEVATION_DECLINED:
                return ELEVATION_DECLINED, ""
            inner = base64.b64decode(match.group(1)).decode("utf-16-le")
        if "Get-NetRoute" in inner:
            return 0, json.dumps(self.protected)
        if "New-NetFirewallRule" in inner:
            if self.block_code:
                return self.block_code, ""
            address = grab(r"-RemoteAddress '([^']+)'", inner)
            description = grab(r"-Description '((?:[^']|'')*)'", inner)
            self.rules = [rule for rule in self.rules if rule["remote"] != [address]]
            for direction in ("Inbound", "Outbound"):
                self.rules.append({"name": f"AlgoGuard block {address}", "direction": direction,
                                   "remote": [address], "description": description.replace(
                                       "''", "'"), "enabled": "True"})
            return 0, ""
        if "Remove-NetFirewallRule" in inner:
            name = grab(r"-DisplayName '([^']+)'", inner)
            self.rules = [rule for rule in self.rules if rule["name"] != name]
            return 0, ""
        if "Get-NetFirewallRule -Group" in inner:
            return 0, json.dumps(self.rules)
        raise AssertionError("unexpected script: " + inner)


def firewall(fake=None, admin=False, windows=True, local=LOCAL):
    fake = fake or FakePowerShell()
    return Firewall(run=fake, is_admin=lambda: admin, windows=windows,
                    local_addresses=lambda: local), fake


def test_blocking_adds_an_inbound_and_an_outbound_rule_and_says_so():
    wall, fake = firewall()
    assert wall.block("45.33.32.156", by="alec", live=True) == "done"
    rules = wall.blocked()
    assert [rule["address"] for rule in rules] == ["45.33.32.156"]
    assert rules[0]["directions"] == ["Inbound", "Outbound"]
    assert rules[0]["blocked_by"] == "alec" and rules[0]["blocked_at"].endswith("UTC")


def test_without_administrator_rights_windows_asks_first():
    wall, fake = firewall(admin=False)
    wall.block("8.8.4.4", by="alec", live=True)
    wrapper = next(script for script in fake.scripts if "RunAs" in script)
    assert "Start-Process" in wrapper and "-Wait" in wrapper
    inner = decoded(wrapper)
    assert f"-Group '{RULE_GROUP}'" in inner and "-Action Block" in inner
    assert "-Direction $direction" in inner and "'Inbound','Outbound'" in inner


def test_as_administrator_the_rule_is_added_directly():
    wall, fake = firewall(admin=True)
    assert wall.block("8.8.4.4", by="alec", live=True) == "done"
    assert not any("RunAs" in script for script in fake.scripts)
    assert any("New-NetFirewallRule" in script for script in fake.scripts)


def test_saying_no_to_windows_leaves_nothing_blocked():
    wall, fake = firewall(FakePowerShell(block_code=ELEVATION_DECLINED))
    assert wall.block("8.8.4.4", by="alec", live=True) == "declined"
    assert wall.blocked() == []


def test_a_failed_change_is_reported_as_failed():
    wall, _ = firewall(FakePowerShell(block_code=1))
    assert wall.block("8.8.4.4", by="alec", live=True) == "failed"


def test_unblocking_removes_both_rules():
    wall, _ = firewall()
    wall.block("8.8.4.4", by="alec", live=True)
    assert wall.unblock("8.8.4.4") == "done"
    assert wall.blocked() == []


def test_a_name_with_quotes_cannot_break_out_of_the_command():
    wall, fake = firewall()
    assert wall.block("8.8.4.4", by="o'neil; Remove-Item C:\\", live=True) == "done"
    rule = wall.blocked()[0]
    assert rule["blocked_by"] == "o'neil; Remove-Item C:\\"
    wrapper = next(script for script in fake.scripts if "RunAs" in script)
    # The quote is doubled, so it stays text inside the elevated script.
    assert "by o''neil; Remove-Item C:\\.'" in decoded(wrapper)


@pytest.mark.parametrize(("address", "live", "reason"), [
    ("nonsense", True, "not an IP address"),
    ("8.8.8.8", False, "seen in live capture"),
    ("203.0.113.5", True, "made-up address"),
    ("192.168.1.23", True, "this PC's own address"),
    ("192.168.1.255", True, "this PC's own address"),
    ("192.168.1.1", True, "router"),
    ("fe80::1", True, "router"),
    ("1.1.1.1", True, "DNS server"),
    ("52.1.2.3", True, "AlgoGuard cloud"),
    ("239.255.255.250", True, "not a device"),
    ("255.255.255.255", True, "not a device"),
    ("127.0.0.1", True, "not a device"),
    ("0.0.0.0", True, "not a device"),
])
def test_addresses_that_must_never_be_blocked_are_refused(address, live, reason):
    wall, fake = firewall()
    said = wall.refusal(address, live=live, cloud=frozenset({"52.1.2.3"}))
    assert said is not None and reason in said
    assert wall.block(address, by="alec", live=live, cloud=frozenset({"52.1.2.3"})) == "refused"
    assert not any("New-NetFirewallRule" in script or "RunAs" in script
                   for script in fake.scripts)


def test_unknown_cloud_addresses_do_not_stop_other_blocks():
    wall, _ = firewall()
    assert wall.refusal("8.8.8.8", live=True, cloud=None) is None


def test_a_device_on_the_network_can_be_blocked():
    wall, _ = firewall()
    assert wall.refusal("192.168.1.40", live=True) is None


def test_off_windows_nothing_runs():
    wall, fake = firewall(windows=False)
    assert not wall.available
    assert wall.blocked() == [] and wall.block("8.8.8.8", by="a", live=True) == "unavailable"
    assert wall.unblock("8.8.8.8") == "unavailable" and fake.scripts == []
    said = wall.refusal("8.8.8.8", live=True)
    assert said is not None and "Windows" in said


@pytest.mark.parametrize("output", ["", "not json", "{}", "[]", "null"])
def test_odd_rule_listings_read_as_nothing_blocked(output):
    wall = Firewall(run=lambda script, timeout: (0, output), is_admin=lambda: True,
                    windows=True, local_addresses=lambda: LOCAL)
    assert wall.blocked() == []


def test_a_single_rule_object_and_text_addresses_are_understood():
    rule = {"name": "AlgoGuard block 8.8.8.8", "direction": "Inbound", "remote": "8.8.8.8",
            "description": "Blocked by AlgoGuard on 2026-12-01 10:00 UTC by alec.",
            "enabled": "True"}
    wall = Firewall(run=lambda script, timeout: (0, json.dumps(rule)), is_admin=lambda: True,
                    windows=True, local_addresses=lambda: LOCAL)
    assert wall.blocked() == [{"address": "8.8.8.8", "directions": ["Inbound"],
                               "blocked_at": "2026-12-01 10:00 UTC", "blocked_by": "alec"}]


def test_the_rule_list_is_cached_briefly_and_refreshed_after_a_change():
    wall, fake = firewall()
    wall.blocked()
    wall.blocked()
    assert sum("Get-NetFirewallRule -Group" in script for script in fake.scripts) == 1
    wall.block("8.8.8.8", by="alec", live=True)
    assert [rule["address"] for rule in wall.blocked()] == ["8.8.8.8"]
