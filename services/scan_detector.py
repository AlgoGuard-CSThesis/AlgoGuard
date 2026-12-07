"""AlgoGuard's port-scan check (release 0.9, DEF-52; spec 2026-12-06 part 1).

The model judges one flow at a time, so a port scan (many short probes, each harmless on its own)
passes it: in test cycle 5 a phone's scan of 235 ports of PC A was flagged no more often than
ordinary traffic, and never as Reconnaissance. This check looks across flows instead. One source
touching at least ``PORT_THRESHOLD`` distinct ports of one destination within ``WINDOW_SECONDS``
is a port scan; from the flow that reaches the threshold on, every flow of that pair while the
count stays there is called Attack, type Reconnaissance.

* Ports are (protocol, port) pairs, so TCP and UDP scans both count.
* Ignored: protocols other than TCP and UDP, flows without a real port or time, group and
  broadcast destinations (discovery traffic sends there on one port), a source equal to its
  destination, and anything that is not an address.
* Time is the flow's last-packet time from the capture, so batching changes nothing, and a flow
  that finishes late never makes newer ports look old.
* Memory is bounded: ports older than the window are dropped, and at most ``MAX_PAIRS`` pairs
  are tracked (the least recently seen goes first).

Why 20: PC A's recorded browsing and generated traffic peaked at 3 distinct ports per pair per
minute; the phone's scan reached 232. A hit changes the verdict and the type only; the model's
probability and score band stay as the model gave them. Kept free of database and web imports,
like services/attack_types.py.
"""

from __future__ import annotations

import heapq
import math
import numbers
from collections import OrderedDict
from dataclasses import dataclass

from services.attack_types import TYPE_FIELDS, TYPE_POLICY, TYPE_SCORES
from services.network_side import LIMITED_BROADCAST, parse

SCAN_POLICY = "port-scan-v1"
SCAN_TYPE = "Reconnaissance"
SCAN_SEVERITY = "Medium"
FOUND_BY = "port_scan"
WINDOW_SECONDS = 60.0
PORT_THRESHOLD = 20
MAX_PAIRS = 10_000
PROTOCOLS = frozenset({"tcp", "udp"})


@dataclass(frozen=True)
class ScanHit:
    """A source that touched ``ports`` distinct ports of a destination within the window."""

    source_ip: str
    destination_ip: str
    ports: int
    window_seconds: float = WINDOW_SECONDS


class _Pair:
    __slots__ = ("heap", "latest", "ports")

    def __init__(self):
        self.ports: dict[tuple[str, int], float] = {}  # (protocol, port) -> last seen
        self.heap: list[tuple[float, tuple[str, int]]] = []  # may hold superseded times
        self.latest = -math.inf


def _real_number(value) -> bool:
    return (isinstance(value, numbers.Real) and not isinstance(value, bool)
            and math.isfinite(value))


class PortScanDetector:
    """One per monitor session; not shared between threads."""

    def __init__(self, window_seconds=WINDOW_SECONDS, threshold=PORT_THRESHOLD,
                 max_pairs=MAX_PAIRS, broadcasts=frozenset()):
        self.window_seconds = float(window_seconds)
        self.threshold = int(threshold)
        self.max_pairs = int(max_pairs)
        self.broadcasts = frozenset(str(address) for address in broadcasts)
        self._pairs: OrderedDict[tuple[str, str], _Pair] = OrderedDict()
        self._clock = -math.inf

    @property
    def tracked_pairs(self) -> int:
        return len(self._pairs)

    def _pair_key(self, source_ip, destination_ip):
        source, destination = parse(source_ip), parse(destination_ip)
        if source is None or destination is None or source == destination:
            return None
        if (destination.is_multicast or destination == LIMITED_BROADCAST
                or str(destination) in self.broadcasts):
            return None
        return str(source), str(destination)

    def observe(self, source_ip, destination_ip, protocol, destination_port, at):
        """A ``ScanHit`` if this flow's pair is scanning, else ``None``."""
        if not _real_number(at):
            return None
        if not isinstance(destination_port, numbers.Integral) or isinstance(destination_port,
                                                                           bool):
            return None
        port = int(destination_port)
        name = str(protocol).lower() if protocol is not None else ""
        if not 1 <= port <= 65535 or name not in PROTOCOLS:
            return None
        key = self._pair_key(source_ip, destination_ip)
        if key is None:
            return None
        at = float(at)
        self._clock = max(self._clock, at)
        self._forget_quiet_pairs()

        pair = self._pairs.get(key)
        if pair is None:
            pair = self._pairs[key] = _Pair()
            while len(self._pairs) > self.max_pairs:
                self._pairs.popitem(last=False)
        else:
            self._pairs.move_to_end(key)
        pair.latest = max(pair.latest, at)
        entry = (name, port)
        seen = max(pair.ports.get(entry, at), at)
        if pair.ports.get(entry) != seen:
            pair.ports[entry] = seen
            heapq.heappush(pair.heap, (seen, entry))
        cutoff = pair.latest - self.window_seconds
        while pair.heap and pair.heap[0][0] < cutoff:
            seen_at, old = heapq.heappop(pair.heap)
            if pair.ports.get(old) == seen_at:  # not seen again since
                del pair.ports[old]
        count = len(pair.ports)
        if count >= self.threshold:
            return ScanHit(key[0], key[1], count, self.window_seconds)
        return None

    def _forget_quiet_pairs(self):
        cutoff = self._clock - self.window_seconds
        while self._pairs:
            key, pair = next(iter(self._pairs.items()))
            if pair.latest >= cutoff:
                return
            del self._pairs[key]


def scan_description(hit: ScanHit) -> str:
    return (f"Port scan: {hit.source_ip} tried {hit.ports} ports of {hit.destination_ip} "
            f"within {hit.window_seconds:g} s (AlgoGuard's port-scan check).")


def mark_scan(result: dict, hit: ScanHit) -> dict:
    """A copy of a flow's ``result`` with the check's verdict: Attack, Reconnaissance, alert
    severity Medium and the description. The model's probability and score band are kept. The
    type model's two guesses are kept if the model called the flow Attack and named it (its own
    type stays in ``model_attack_type``); they are never invented."""
    typed = (result.get("prediction") == "Attack"
             and result.get("attack_type_policy") == TYPE_POLICY
             and result.get("attack_type_guess_1") is not None)
    marked = dict(result)
    marked.update(
        prediction="Attack", confidence=100.0, alert_severity=SCAN_SEVERITY,
        alert_description=scan_description(hit), found_by=FOUND_BY, scan_ports=hit.ports,
        model_attack_type=result.get("attack_type") if typed else None,
        attack_type=SCAN_TYPE, attack_type_policy=SCAN_POLICY,
    )
    if not typed:
        marked.update(dict.fromkeys(TYPE_FIELDS[1:5]))
        marked[TYPE_SCORES] = None
    return marked
