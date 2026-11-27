"""What to do about an attack (release 0.7, spec 2026-11-27 section 6.8).

Advice only: AlgoGuard never runs a command. The levels follow the containment, eradication and
recovery order of NIST SP 800-61; the type meanings follow the UNSW-NB15 authors' descriptions
(Moustafa & Slay, 2015).
"""

import ipaddress
import socket
import threading
from urllib.parse import urlsplit

GUIDE_VERSION = "response-guide-v1"
LEVEL_OF = {"Reconnaissance": 1, "Analysis": 1, "Fuzzers": 1, "DoS": 1, "Generic": 1,
            "Exploits": 2, "Shellcode": 2, "Backdoor": 3, "Worms": 3}
SERIOUS = ("Backdoor", "Worms")
TITLES = {1: "Block the address", 2: "Block the address, then check this PC",
          3: "Isolate this PC"}
MEANINGS = {
    "Reconnaissance": "Someone is gathering information about this network, for example "
                      "scanning for open ports and services.",
    "Analysis": "Probing such as port scans, spam or attempts on web files.",
    "Fuzzers": "Junk or random data sent to a program to make it crash or hang.",
    "DoS": "A flood meant to make a service or computer unavailable.",
    "Generic": "An attack that works against a whole class of encryption, whatever its "
               "details.",
    "Exploits": "An attempt to use a known flaw in an operating system or program.",
    "Shellcode": "A small piece of attack code sent as part of a break-in attempt.",
    "Backdoor": "A hidden way into a computer or its data that gets around its security.",
    "Worms": "Malware that copies itself to spread to other computers.",
}
BLOCK_STEP = "Block the outside address on your router or firewall."
# Only when the guide shows a command (DEF-35): reports, manual entries and flows without a
# single public address show none.
BLOCK_STEP_WITH_COMMAND = ("Block the outside address on your router or firewall, or on this PC "
                           "with the command below.")
STEPS = {
    1: [BLOCK_STEP, "Watch the alerts for this address."],
    2: [BLOCK_STEP,
        "Install the latest updates for Windows and for the program that was targeted.",
        "Run a full antivirus scan of this PC.",
        "Look for programs, accounts or scheduled tasks you do not recognise."],
    3: ["Disconnect this PC from the network now: unplug the cable or turn off Wi-Fi.",
        "Tell your administrator.",
        "Run a full antivirus scan of this PC.",
        "Change your passwords from another device.",
        "Check the other PCs on the same network."],
}
TYPE_STEPS = {
    "Fuzzers": "Check that the targeted program is updated and still running.",
    "Generic": "Check that the targeted program is updated and still running.",
    "DoS": "If the traffic comes from many addresses, tell the network administrator.",
}
FALSE_ALARM = ("AlgoGuard can be wrong: about 4 in 100 normal browsing flows are flagged. If "
               "this address is a site you were using, mark the alert Resolved instead of "
               "blocking.")
UNCLEAR_NOTE = ("AlgoGuard cannot tell which kind of attack this is: it could be a flood, a "
                "scan or a hidden break-in.")
UNTYPED_NOTE = ("This alert has no attack type: it was recorded before types existed or by a "
                "model without them.")
SERIOUS_NOTE = "One of the closest guesses is {names}: tell your administrator."
AFTER = "Mark the alert Acknowledged while you work on it and Resolved when it is handled."

_CLOUD = {}
_CLOUD_LOCK = threading.Lock()


def outside_address(source_ip, destination_ip):
    """The flow's only public (global) IPv4 endpoint, or ``None``."""
    found = []
    for value in (source_ip, destination_ip):
        try:
            address = ipaddress.ip_address(str(value))
        except ValueError:
            continue
        if address.version == 4 and address.is_global:
            found.append(str(address))
    return found[0] if len(found) == 1 else None


def firewall_commands(address):
    """PowerShell commands that block ``address`` both ways on this PC, and remove the block."""
    name = f"AlgoGuard block {address}"
    block = "; ".join(
        f'New-NetFirewallRule -DisplayName "{name}" -Direction {direction} '
        f"-RemoteAddress {address} -Action Block" for direction in ("Inbound", "Outbound"))
    return block, f'Remove-NetFirewallRule -DisplayName "{name}"'


def cloud_addresses(url) -> frozenset | None:
    """The IPv4 addresses of the cloud project's host, or ``None`` if they are unknown."""
    host = urlsplit(url or "").hostname
    if not host:
        return None
    with _CLOUD_LOCK:
        if host in _CLOUD:
            return _CLOUD[host]
    try:
        infos = socket.getaddrinfo(host, 443, family=socket.AF_INET)
    except OSError:
        return None
    found = frozenset(info[4][0] for info in infos)
    with _CLOUD_LOCK:
        _CLOUD[host] = found
    return found


def guide(attack_type, guess_1=None, guess_2=None, source_ip=None, destination_ip=None,
          cloud: frozenset | None = frozenset()):
    """The response guide for one Attack.

    ``cloud`` is ``cloud_addresses(...)``: an address in it never gets a command, and ``None``
    (unknown) means no command at all.
    """
    typed = attack_type in LEVEL_OF
    level = LEVEL_OF[attack_type] if typed else 2
    steps = list(STEPS[level]) + ([TYPE_STEPS[attack_type]] if attack_type in TYPE_STEPS else [])
    guesses = [name for name in (guess_1, guess_2) if name] if not typed else []
    serious = [name for name in guesses if name in SERIOUS]
    address = outside_address(source_ip, destination_ip)
    command = None
    if level < 3 and address and cloud is not None and address not in cloud:
        block, unblock = firewall_commands(address)
        command = {"address": address, "block": block, "unblock": unblock}
        steps[0] = BLOCK_STEP_WITH_COMMAND
    endpoints = [str(ip) for ip in (source_ip, destination_ip) if ip] if not address else []
    return {
        "version": GUIDE_VERSION, "type": attack_type, "level": level, "title": TITLES[level],
        "meaning": MEANINGS[attack_type] if typed else None,
        "unclear_note": None if typed else (UNCLEAR_NOTE if attack_type else UNTYPED_NOTE),
        "guesses": guesses,
        "serious_note": SERIOUS_NOTE.format(names=" or ".join(serious)) if serious else None,
        "false_alarm": FALSE_ALARM, "steps": steps, "command": command,
        "endpoints": endpoints, "after": AFTER,
    }
