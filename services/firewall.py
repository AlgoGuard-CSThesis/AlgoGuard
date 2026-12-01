"""Blocking an address in Windows Firewall, only when a person presses Block (release 0.8, spec 7).

AlgoGuard never blocks anything by itself. A block is two Windows Firewall rules (inbound and
outbound) in the group "AlgoGuard", named "AlgoGuard block ADDRESS". Changing the firewall needs
administrator rights, so unless AlgoGuard already runs as administrator, Windows asks the person
first (User Account Control). Reading the rules needs no rights. Addresses whose block would cut
this PC off, or that are not real devices, are refused before anything runs.
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import threading
import time
from datetime import datetime, timezone

from services import network_side

RULE_GROUP = "AlgoGuard"
RULE_PREFIX = "AlgoGuard block "
ELEVATION_DECLINED = 1223  # ERROR_CANCELLED: the person said No to Windows' question
CHANGE_TIMEOUT = 120.0  # the permission question waits for a person
READ_TIMEOUT = 30.0
RULES_CACHE_SECONDS = 30.0
PROTECTED_CACHE_SECONDS = 60.0
_DESCRIPTION = re.compile(
    r"^Blocked by AlgoGuard on (\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC) by (.*)\.$", re.S)

LIST_SCRIPT = (
    "$ErrorActionPreference = 'Stop'\n"
    f"$rules = @(Get-NetFirewallRule -Group '{RULE_GROUP}' -ErrorAction SilentlyContinue)\n"
    "$out = @(foreach ($rule in $rules) {\n"
    "  $filter = $rule | Get-NetFirewallAddressFilter\n"
    "  [pscustomobject]@{ name = $rule.DisplayName; direction = [string]$rule.Direction;\n"
    "    remote = @($filter.RemoteAddress); description = $rule.Description;\n"
    "    enabled = [string]$rule.Enabled }\n"
    "})\n"
    "ConvertTo-Json -InputObject $out -Compress -Depth 3\n"
)
PROTECTED_SCRIPT = (
    "$ErrorActionPreference = 'SilentlyContinue'\n"
    "$gateways = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' |\n"
    "  Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' -and $_.NextHop -ne '::' } |\n"
    "  ForEach-Object { [string]$_.NextHop })\n"
    "$dns = @(Get-DnsClientServerAddress | ForEach-Object { $_.ServerAddresses } |\n"
    "  ForEach-Object { [string]$_ })\n"
    "ConvertTo-Json -InputObject @{ gateways = $gateways; dns = $dns } -Compress\n"
)


def _quote(text) -> str:
    """A PowerShell single-quoted string: only the quote itself needs doubling."""
    return "'" + str(text).replace("'", "''") + "'"


def _encoded(script) -> str:
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def _powershell(script, timeout):
    """Run a script in a hidden PowerShell; (exit code, standard output)."""
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-EncodedCommand", _encoded(script)],
            capture_output=True, text=True, timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""
    return result.returncode, result.stdout or ""


def _running_as_admin() -> bool:
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


class Firewall:
    def __init__(self, run=None, is_admin=None, windows=None, local_addresses=None):
        self._run = run or _powershell
        self._is_admin = is_admin or _running_as_admin
        self.available = (os.name == "nt") if windows is None else bool(windows)
        self._local = local_addresses or network_side.this_pc_addresses
        self._lock = threading.Lock()
        self._rules = None  # (monotonic time, list)
        self._protected = None  # (monotonic time, dict or None)

    # -- reading -------------------------------------------------------------------------------

    def warm(self):
        """Read the rules and the protected addresses once, so the first page is quick."""
        if self.available:
            self.blocked()
            self._protected_addresses()

    def blocked(self) -> list[dict]:
        """AlgoGuard's block rules, one entry per address, read at most every 30 seconds."""
        if not self.available:
            return []
        with self._lock:
            cached = self._rules
        if cached and time.monotonic() - cached[0] < RULES_CACHE_SECONDS:
            return [dict(rule) for rule in cached[1]]
        code, output = self._run(LIST_SCRIPT, READ_TIMEOUT)
        rules = self._parse_rules(output) if code == 0 else []
        with self._lock:
            self._rules = (time.monotonic(), rules)
        return [dict(rule) for rule in rules]

    @staticmethod
    def _parse_rules(output) -> list[dict]:
        try:
            data = json.loads(output) if output and output.strip() else []
        except ValueError:
            return []
        found: dict[str, dict] = {}
        for rule in _as_list(data):
            if not isinstance(rule, dict) or not str(rule.get("name", "")).startswith(RULE_PREFIX):
                continue
            remote = [network_side.parse(value) for value in _as_list(rule.get("remote"))]
            addresses = [str(value) for value in remote if value is not None]
            if not addresses:
                continue
            entry = found.setdefault(addresses[0], {"address": addresses[0], "directions": [],
                                                    "blocked_at": None, "blocked_by": None})
            direction = str(rule.get("direction") or "")
            if direction in ("Inbound", "Outbound") and direction not in entry["directions"]:
                entry["directions"].append(direction)
                entry["directions"].sort()
            match = _DESCRIPTION.match(str(rule.get("description") or ""))
            if match:
                entry["blocked_at"], entry["blocked_by"] = match.group(1), match.group(2)
        return [found[address] for address in sorted(found)]

    def _protected_addresses(self):
        """{"gateways": set, "dns": set}, or None when they could not be read."""
        with self._lock:
            cached = self._protected
        if cached and time.monotonic() - cached[0] < PROTECTED_CACHE_SECONDS:
            return cached[1]
        code, output = self._run(PROTECTED_SCRIPT, READ_TIMEOUT)
        value = None
        if code == 0:
            try:
                data = json.loads(output)
                value = {key: {str(address) for address in (
                    network_side.parse(item) for item in _as_list(data.get(key)))
                    if address is not None} for key in ("gateways", "dns")}
            except (ValueError, AttributeError, TypeError):
                value = None
        with self._lock:
            self._protected = (time.monotonic(), value)
        return value

    def asks_permission(self) -> bool:
        """Whether Windows asks for administrator permission before a change: not when AlgoGuard
        already runs as administrator (DEF-44)."""
        return self.available and not self._is_admin()

    # -- what may be blocked ---------------------------------------------------------------------

    def refusal(self, address, *, live, cloud: frozenset | None = frozenset()) -> str | None:
        """Why ``address`` must not be blocked, or ``None`` when it may be."""
        if not self.available:
            return "Blocking works on Windows only."
        parsed = network_side.parse(address)
        if parsed is None:
            return "That is not an IP address."
        if not live:
            return ("AlgoGuard only blocks addresses seen in live capture: this one comes from a "
                    "replay or a manual entry.")
        if network_side.is_made_up(parsed):
            return "This is a made-up address from the sample replay."
        if (parsed.is_loopback or parsed.is_unspecified or parsed.is_multicast
                or parsed == network_side.LIMITED_BROADCAST):
            return "This is not a device address (loopback, broadcast or multicast)."
        text = str(parsed)
        if text in self._local():
            return "This is this PC's own address."
        if cloud and text in cloud:
            return "This is the AlgoGuard cloud: blocking it would stop AlgoGuard from working."
        protected = self._protected_addresses()
        if protected is None:
            return ("AlgoGuard could not read this PC's router and DNS addresses, so it blocks "
                    "nothing for now. Try again in a minute.")
        if text in protected["gateways"]:
            return ("This is your router (the default gateway): blocking it would cut this PC off "
                    "the network.")
        if text in protected["dns"]:
            return ("This is a DNS server this PC uses: blocking it would stop websites from "
                    "loading.")
        return None

    # -- changing --------------------------------------------------------------------------------

    def _change(self, script) -> int:
        if self._is_admin():
            code, _ = self._run(script, CHANGE_TIMEOUT)
            return code
        wrapper = (
            "$ErrorActionPreference = 'Stop'\n"
            "try {\n"
            "  $process = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru "
            "-WindowStyle Hidden -ArgumentList '-NoProfile','-NonInteractive','-ExecutionPolicy',"
            f"'Bypass','-EncodedCommand','{_encoded(script)}'\n"
            "  exit $process.ExitCode\n"
            "} catch {\n"
            "  $native = $_.Exception.InnerException.NativeErrorCode\n"
            f"  if ($native -eq {ELEVATION_DECLINED} -or $_.Exception.Message -match 'cancel') "
            f"{{ exit {ELEVATION_DECLINED} }}\n"
            "  exit 1\n"
            "}\n"
        )
        code, _ = self._run(wrapper, CHANGE_TIMEOUT)
        return code

    def _after_change(self, code, address, wanted) -> str:
        with self._lock:
            self._rules = None
        if code == ELEVATION_DECLINED:
            return "declined"
        present = any(rule["address"] == address for rule in self.blocked())
        return "done" if code == 0 and present == wanted else "failed"

    def block(self, address, *, by, live, cloud: frozenset | None = frozenset()) -> str:
        """``done``, ``declined``, ``failed``, ``refused`` or ``unavailable``."""
        if not self.available:
            return "unavailable"
        if self.refusal(address, live=live, cloud=cloud):
            return "refused"
        text = str(network_side.parse(address))
        name = RULE_PREFIX + text
        who = " ".join(str(by or "unknown").split())[:60] or "unknown"
        when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        description = f"Blocked by AlgoGuard on {when} by {who}."
        script = (
            "$ErrorActionPreference = 'Stop'\n"
            "try {\n"
            f"  Get-NetFirewallRule -DisplayName {_quote(name)} -ErrorAction SilentlyContinue | "
            "Remove-NetFirewallRule\n"
            "  foreach ($direction in 'Inbound','Outbound') {\n"
            f"    New-NetFirewallRule -DisplayName {_quote(name)} -Group {_quote(RULE_GROUP)} "
            f"-Direction $direction -RemoteAddress {_quote(text)} -Action Block -Profile Any "
            f"-Description {_quote(description)} | Out-Null\n"
            "  }\n"
            "  exit 0\n"
            "} catch { exit 1 }\n"
        )
        return self._after_change(self._change(script), text, True)

    def unblock(self, address) -> str:
        """``done``, ``declined``, ``failed``, ``refused`` or ``unavailable``."""
        if not self.available:
            return "unavailable"
        parsed = network_side.parse(address)
        if parsed is None:
            return "refused"
        text = str(parsed)
        script = (
            "$ErrorActionPreference = 'Stop'\n"
            "try {\n"
            f"  Get-NetFirewallRule -DisplayName {_quote(RULE_PREFIX + text)} "
            "-ErrorAction SilentlyContinue | Remove-NetFirewallRule\n"
            "  exit 0\n"
            "} catch { exit 1 }\n"
        )
        return self._after_change(self._change(script), text, False)
