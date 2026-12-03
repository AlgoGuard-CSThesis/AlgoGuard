"""Release 0.7: what to do about an attack (spec 6.8). Advice only; nothing is run."""

import socket

import pytest

from services import response_guide
from services.response_guide import (
    FALSE_ALARM,
    cloud_addresses,
    firewall_commands,
    guide,
    outside_address,
)

PRIVATE = "192.168.1.20"
DOCUMENTATION = "203.0.113.9"  # reserved for documentation, so not a global address
PUBLIC = "8.8.4.4"


@pytest.mark.parametrize("attack_type, level", [
    ("Reconnaissance", 1), ("Analysis", 1), ("Fuzzers", 1), ("DoS", 1), ("Generic", 1),
    ("Exploits", 2), ("Shellcode", 2), ("Backdoor", 3), ("Worms", 3),
])
def test_each_type_has_its_level(attack_type, level):
    advice = guide(attack_type)
    assert advice["level"] == level and advice["meaning"] and advice["steps"]
    assert advice["false_alarm"] == FALSE_ALARM and advice["unclear_note"] is None


def test_some_types_add_their_own_step():
    assert any("updated" in step for step in guide("Fuzzers")["steps"])
    assert any("many addresses" in step for step in guide("DoS")["steps"])
    assert guide("Reconnaissance")["steps"] == guide("Analysis")["steps"]


def test_unclear_gets_level_two_never_isolation():
    for guesses in (("DoS", "Exploits"), ("Backdoor", "DoS"), ("Worms", "Backdoor")):
        advice = guide("Unclear", *guesses)
        assert advice["level"] == 2 and advice["unclear_note"]
        assert advice["guesses"] == list(guesses)


def test_unclear_shows_its_closest_guesses_with_their_percentages():
    """Release 0.8.4: the two closest guesses are shown with the model's estimates."""
    advice = guide("Unclear", "DoS", "Exploits", p1=0.41, p2=0.38)
    assert advice["guesses"] == ["DoS", "Exploits"]
    assert advice["guess_labels"] == ["DoS 41%", "Exploits 38%"]
    assert guide("Unclear", "DoS", "Worms", p1=0.5, p2=0.004)["guess_labels"] == [
        "DoS 50%", "Worms <1%"]
    # Rows without estimates (older uploads) keep the plain names; a named type has no guesses.
    assert guide("Unclear", "DoS", "Exploits")["guess_labels"] == ["DoS", "Exploits"]
    assert guide("Exploits", "Exploits", "DoS", p1=0.6, p2=0.2)["guess_labels"] == []


def test_unclear_with_a_serious_guess_says_tell_the_administrator():
    assert "Backdoor" in guide("Unclear", "Backdoor", "DoS")["serious_note"]
    assert guide("Unclear", "DoS", "Exploits")["serious_note"] is None
    assert guide("Backdoor", "Backdoor", "DoS")["serious_note"] is None  # named: level 3


def test_an_untyped_alert_gets_the_cautious_guide():
    advice = guide(None)
    assert advice["level"] == 2 and "no attack type" in advice["unclear_note"]


def test_the_outside_address_is_the_only_public_one():
    assert outside_address(PRIVATE, PUBLIC) == PUBLIC
    assert outside_address(PUBLIC, PRIVATE) == PUBLIC
    assert outside_address(PRIVATE, "10.0.0.1") is None
    assert outside_address(PUBLIC, "1.1.1.1") is None
    assert outside_address("manual", None) is None
    assert outside_address(PRIVATE, DOCUMENTATION) is None
    assert outside_address(PRIVATE, "2001:4860:4860::8888") is None  # IPv4 only


def test_the_command_blocks_both_directions_and_can_be_removed():
    block, unblock = firewall_commands(PUBLIC)
    assert block.count("New-NetFirewallRule") == 2
    assert "-Direction Inbound" in block and "-Direction Outbound" in block
    assert f"-RemoteAddress {PUBLIC}" in block and "-Action Block" in block
    assert unblock == f'Remove-NetFirewallRule -DisplayName "AlgoGuard block {PUBLIC}"'


def test_a_command_only_for_levels_one_and_two_with_a_known_outside_address():
    assert guide("Reconnaissance", source_ip=PUBLIC, destination_ip=PRIVATE)["command"]
    assert guide("Exploits", source_ip=PRIVATE, destination_ip=PUBLIC)["command"]
    assert guide("Unclear", "DoS", "Exploits", PUBLIC, PRIVATE)["command"]
    assert guide("Backdoor", source_ip=PUBLIC, destination_ip=PRIVATE)["command"] is None
    both = guide("Reconnaissance", source_ip=PRIVATE, destination_ip="10.0.0.1")
    assert both["command"] is None and both["endpoints"] == [PRIVATE, "10.0.0.1"]
    assert guide("Reconnaissance", source_ip=PUBLIC, destination_ip=PRIVATE)["endpoints"] == []


def test_never_a_command_for_the_cloud_or_when_the_cloud_is_unknown():
    cloud = frozenset({PUBLIC})
    assert guide("DoS", source_ip=PUBLIC, destination_ip=PRIVATE, cloud=cloud)["command"] is None
    assert guide("DoS", source_ip=PUBLIC, destination_ip=PRIVATE, cloud=None)["command"] is None


def test_cloud_addresses_resolve_and_only_successes_are_cached(monkeypatch):
    calls = []

    def fake_getaddrinfo(host, port, family=0, *args, **kwargs):
        calls.append(host)
        if len(calls) == 1:
            raise OSError("offline")
        return [(socket.AF_INET, 1, 6, "", ("198.51.100.7", port))]

    monkeypatch.setattr(response_guide.socket, "getaddrinfo", fake_getaddrinfo)
    response_guide._CLOUD.clear()
    assert cloud_addresses("https://project.example.test") is None
    assert cloud_addresses("https://project.example.test") == frozenset({"198.51.100.7"})
    assert cloud_addresses("https://project.example.test") == frozenset({"198.51.100.7"})
    assert len(calls) == 2
    assert cloud_addresses("") is None and cloud_addresses(None) is None


def test_a_hand_made_block_lands_in_algoguards_group():
    """Release 0.8: the Blocked page lists rules made with the shown command too."""
    block, _ = firewall_commands(PUBLIC)
    assert block.count('-Group "AlgoGuard"') == 2


# -- release 0.8: with a direction the guide knows which side to act on ------------------------


def test_an_incoming_device_on_your_network_gets_find_it_advice_and_a_command():
    advice = guide("Reconnaissance", source_ip="192.168.1.40", destination_ip=PRIVATE,
                   direction="incoming", live=True)
    assert advice["remote"] == "192.168.1.40" and advice["place"] == "network"
    assert "A device on your network (192.168.1.40)" in advice["steps"][0]
    assert "router's list of connected devices" in advice["steps"][0]
    assert advice["command"]["address"] == "192.168.1.40"


def test_an_incoming_address_on_the_internet_is_named_in_the_block_step():
    advice = guide("DoS", source_ip=PUBLIC, destination_ip=PRIVATE, direction="incoming",
                   live=True)
    assert advice["steps"][0].startswith(f"Block {PUBLIC} on your router or firewall")
    assert advice["command"]["address"] == PUBLIC and advice["false_alarm"] == FALSE_ALARM


def test_an_outgoing_alert_says_it_is_probably_browsing():
    advice = guide("Exploits", source_ip=PRIVATE, destination_ip=PUBLIC, direction="outgoing",
                   live=True)
    assert advice["remote"] == PUBLIC and advice["outgoing"]
    assert advice["steps"][0].startswith(f"This PC connected to {PUBLIC}")
    assert "Most outgoing alerts" in advice["false_alarm"]


def test_replays_and_unknown_clouds_never_get_a_command():
    for live, cloud in ((False, frozenset()), (True, None), (True, frozenset({PUBLIC}))):
        advice = guide("DoS", source_ip=PUBLIC, destination_ip=PRIVATE, direction="incoming",
                       live=live, cloud=cloud)
        assert advice["command"] is None
        assert not any("button below" in step for step in advice["steps"])
    made_up = guide("DoS", source_ip=DOCUMENTATION, destination_ip=PRIVATE,
                    direction="incoming", live=True)
    assert made_up["command"] is None and made_up["place"] == "internet"


def test_a_trusted_address_is_still_an_alert_with_a_reminder():
    advice = guide("Exploits", source_ip="192.168.1.40", destination_ip=PRIVATE,
                   direction="incoming", live=True,
                   book_entry={"name": "Printer", "trusted": True})
    assert advice["name"] == "Printer" and advice["trusted"]
    assert "You marked 192.168.1.40 as trusted (Printer)" in advice["trusted_note"]
    assert advice["level"] == 2  # trust changes nothing about how serious it is
    untrusted = guide("Exploits", source_ip="192.168.1.40", destination_ip=PRIVATE,
                      direction="incoming", live=True, book_entry={"name": "Printer",
                                                                   "trusted": False})
    assert untrusted["trusted_note"] is None and untrusted["name"] == "Printer"


def test_level_three_still_isolates_this_pc_whatever_the_direction():
    advice = guide("Backdoor", source_ip=PUBLIC, destination_ip=PRIVATE, direction="incoming",
                   live=True)
    assert advice["command"] is None and advice["steps"][0].startswith("Disconnect this PC")


def test_without_a_direction_the_0_7_guide_is_unchanged():
    assert guide("DoS", source_ip=PUBLIC, destination_ip=PRIVATE) == guide(
        "DoS", source_ip=PUBLIC, destination_ip=PRIVATE, direction=None)
    assert guide("DoS", source_ip=PUBLIC, destination_ip=PRIVATE, direction="passing")[
        "steps"][0].startswith("Block the outside address")


def test_the_first_step_mentions_a_command_only_when_one_is_shown():
    """DEF-35: no "command below" when the guide shows no command."""
    shown = guide("Reconnaissance", source_ip=PUBLIC, destination_ip=PRIVATE)
    assert shown["command"] and "command below" in shown["steps"][0]
    for advice in (guide("Reconnaissance"), guide("Exploits"), guide("Unclear", "DoS", "Exploits"),
                   guide("DoS", source_ip=PRIVATE, destination_ip="10.0.0.1"),
                   guide("DoS", source_ip=PUBLIC, destination_ip=PRIVATE, cloud=None)):
        assert advice["command"] is None
        assert not any("command below" in step for step in advice["steps"]), advice["steps"]
        assert advice["steps"][0].startswith("Block the outside address")
