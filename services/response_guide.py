"""What to do about an attack (release 0.7, spec 2026-11-27 section 6.8; 0.8, spec 2026-11-30 4.7).

Advice only: the guide itself runs nothing; since 0.8 the Alerts page can block an address when a
person presses Block (services/firewall.py). The levels follow the containment, eradication and
recovery order of NIST SP 800-61; the type meanings follow the UNSW-NB15 authors' descriptions
(Moustafa & Slay, 2015). With a flow's direction (0.8) the guide knows which side to act on.
"""

import ipaddress
import socket
import threading
from urllib.parse import urlsplit

from services.attack_types import percent_text
from services.network_side import is_made_up, parse, place, remote_address

GUIDE_VERSION = "response-guide-v2"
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
# Release 0.8: the first step once the direction says who the other side is.
INCOMING_NETWORK_STEP = ("A device on your network ({address}) did this. Find it in your router's "
                         "list of connected devices, then disconnect it or tell its owner, and "
                         "scan it.")
INCOMING_INTERNET_STEP = "Block {address} on your router or firewall."
OUTGOING_STEP = ("This PC connected to {address}. If you did not open a site or program that uses "
                 "it, block it and check this PC.")
OUTGOING_NETWORK_STEP = ("This PC connected to {address} on your network. If you do not know why, "
                         "find which device it is in your router's list of connected devices.")
BUTTON_NOTE = " You can also block it on this PC with the Block button below."
OUTGOING_FALSE_ALARM = ("Most outgoing alerts are false alarms from normal browsing: about 4 in "
                        "100 normal browsing flows are flagged. If {address} is a site you were "
                        "using, mark the alert Resolved instead of blocking.")
TRUSTED_NOTE = ("You marked {address} as trusted{name}. A trusted device can still be infected or "
                "misused: check it before you dismiss the alert.")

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
        f'New-NetFirewallRule -DisplayName "{name}" -Group "AlgoGuard" -Direction {direction} '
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


def _device_address(address) -> bool:
    parsed = parse(address)
    return parsed is not None and not (parsed.is_loopback or parsed.is_unspecified
                                       or parsed.is_multicast or is_made_up(parsed))


def _first_step(direction, where, remote, command) -> str:
    if direction == "incoming":
        step = (INCOMING_NETWORK_STEP if where == "network" else INCOMING_INTERNET_STEP).format(
            address=remote)
        if command and where != "network":
            return step[:-1] + ", or on this PC with the Block button below."
    else:
        step = (OUTGOING_STEP if where == "internet" else OUTGOING_NETWORK_STEP).format(
            address=remote)
    return step + BUTTON_NOTE if command else step


def guide(attack_type, guess_1=None, guess_2=None, source_ip=None, destination_ip=None,
          cloud: frozenset | None = frozenset(), direction=None, live=None, book_entry=None,
          blockable=True, p1=None, p2=None):
    """The response guide for one Attack.

    ``cloud`` is ``cloud_addresses(...)``: an address in it never gets a command, and ``None``
    (unknown) means no command at all. Release 0.8: with an ``incoming`` or ``outgoing``
    ``direction`` the remote address is the one to act on; ``live`` False (a replay or a manual
    entry) never gets a command; ``book_entry`` is this PC's name and trusted mark for it;
    ``blockable`` False (Block refuses it, or the alert is another computer's) offers no Block.
    Release 0.8.4: ``p1`` and ``p2`` are the closest guesses' estimates, shown with them.
    """
    typed = attack_type in LEVEL_OF
    level = LEVEL_OF[attack_type] if typed else 2
    steps = list(STEPS[level]) + ([TYPE_STEPS[attack_type]] if attack_type in TYPE_STEPS else [])
    pairs = [(name, p) for name, p in ((guess_1, p1), (guess_2, p2)) if name] if not typed else []
    guesses = [name for name, _ in pairs]
    guess_labels = [f"{name} {percent_text(p)}" if p is not None else name for name, p in pairs]
    serious = [name for name in guesses if name in SERIOUS]
    false_alarm = FALSE_ALARM
    remote = remote_address(direction, source_ip, destination_ip)
    where = place(remote) if remote else None
    command = None
    if remote:
        if (level < 3 and blockable and live is not False and _device_address(remote)
                and cloud is not None and remote not in cloud):
            block, unblock = firewall_commands(remote)
            command = {"address": remote, "block": block, "unblock": unblock}
        if level < 3:
            steps[0] = _first_step(direction, where, remote, command)
            if direction == "outgoing":
                false_alarm = OUTGOING_FALSE_ALARM.format(address=remote)
        endpoints = []
    else:
        address = outside_address(source_ip, destination_ip)
        if level < 3 and address and cloud is not None and address not in cloud:
            block, unblock = firewall_commands(address)
            command = {"address": address, "block": block, "unblock": unblock}
            steps[0] = BLOCK_STEP_WITH_COMMAND
        endpoints = [str(ip) for ip in (source_ip, destination_ip) if ip] if not address else []
    entry = book_entry or {}
    trusted = bool(entry.get("trusted")) and remote is not None
    return {
        "version": GUIDE_VERSION, "type": attack_type, "level": level, "title": TITLES[level],
        "meaning": MEANINGS[attack_type] if typed else None,
        "unclear_note": None if typed else (UNCLEAR_NOTE if attack_type else UNTYPED_NOTE),
        "guesses": guesses, "guess_labels": guess_labels,
        "serious_note": SERIOUS_NOTE.format(names=" or ".join(serious)) if serious else None,
        "false_alarm": false_alarm, "steps": steps, "command": command,
        "endpoints": endpoints, "after": AFTER,
        "direction": direction if remote else None, "remote": remote, "place": where,
        "outgoing": direction == "outgoing" and remote is not None,
        "name": (entry.get("name") or None) if remote else None, "trusted": trusted,
        "trusted_note": TRUSTED_NOTE.format(
            address=remote, name=f" ({entry['name']})" if entry.get("name") else "")
        if trusted else None,
    }
