"""Logic of the AlgoGuard launcher window: status, settings, commands. Standard library only.

The window (algoguard_launcher.pyw) runs before the venv folder exists, so nothing here may
import a project module or a third-party package. The settings file is judged by the
installation's own ``config.py``; this module only reads and writes its two cloud lines.
"""
from __future__ import annotations

import ctypes
import hashlib
import http.client
import os
import platform
import re
import socket
import subprocess
import sys
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path

# AlgoGuard runs on PYTHON_MINIMUM, the release its models were made with, or any later release
# of the same series (3.14): an update within 3.14 keeps the same packages and reads the same model
# files. ALGOGUARD.cmd installs PYTHON_INSTALL when it finds no such Python. Both values are also
# in find_python.cmd, which ALGOGUARD.cmd and SETUP_ALGOGUARD.cmd use; model_runtime.py applies
# the same rule to models.
PYTHON_MINIMUM = "3.14.6"
PYTHON_INSTALL = "3.14.10"
URL_NAME = "NEXT_PUBLIC_SUPABASE_URL"
KEY_NAME = "NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY"
DEFAULT_PORT = 5000

# Npcap, for live capture: the version PC A and PC B run. npcap.com publishes no checksum, so this
# is the SHA-256 of the installer downloaded on 2026-11-18, whose Windows signature was valid and
# from Nmap Software LLC. The free edition cannot install silently: its own installer asks.
NPCAP_VERSION = "1.88"
NPCAP_URL = f"https://npcap.com/dist/npcap-{NPCAP_VERSION}.exe"
NPCAP_SHA256 = "a2f4ec1e5ea353ff67efd24b2ebf081ba44532410fae8d5e146af0310aa4f56b"
NPCAP_PAGE = "https://npcap.com"
MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024

SET_UP_QUESTION = ("AlgoGuard is not set up on this computer yet.\n\nSet it up now? It downloads "
                   "AlgoGuard's Python packages and takes 2 to 10 minutes.")
NPCAP_HINT = ("Live capture needs Npcap: press Install Npcap. Replaying recorded files works "
              "without it.")

# The window's logo, made from static/Algoguard_Logo.png: the title bar and taskbar icon
# (16 to 256 px) and the small picture beside the heading. Paths are inside the installation.
LOGO_ICON = Path("static") / "Algoguard_Logo.ico"
LOGO_PICTURE = Path("static") / "Algoguard_Logo_32.png"
# The name the window's taskbar button is grouped under, instead of pythonw.exe.
APP_ID = "AlgoGuard.Launcher"

# Windows gives every .cmd file the same icon, so the logo goes on a shortcut to ALGOGUARD.cmd:
# one in the AlgoGuard folder and one on the Desktop (release 0.11.2). The marker records that the
# window made them, so a shortcut someone deleted is not made again; Set up makes them again.
SHORTCUT_NAME = "AlgoGuard.lnk"
SHORTCUTS_MARKER = ".algoguard-shortcuts"
# Windows' own shortcut maker (WScript.Shell), run by PowerShell. The paths come in through the
# environment, never pasted into this text, so no folder name can change what it runs. A Desktop
# "AlgoGuard" shortcut that opens another AlgoGuard folder is left as it is, unless that folder's
# ALGOGUARD.cmd is gone (a deleted installation). One line per place: made|<shortcut>,
# taken|<shortcut> or failed|<place>|<reason>.
SHORTCUT_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$shell = New-Object -ComObject WScript.Shell
$desktop = if ($env:AG_DESKTOP) { $env:AG_DESKTOP } else { [Environment]::GetFolderPath('Desktop') }
foreach ($place in @($env:AG_FOLDER, $desktop)) {
    if (-not $place) { continue }
    try {
        $path = Join-Path $place 'AlgoGuard.lnk'
        if (($place -ne $env:AG_FOLDER) -and (Test-Path -LiteralPath $path)) {
            $existing = $shell.CreateShortcut($path).TargetPath
            if ($existing -and ($existing -ne $env:AG_TARGET) -and
                (Test-Path -LiteralPath $existing)) { "taken|$path"; continue }
        }
        $link = $shell.CreateShortcut($path)
        $link.TargetPath = $env:AG_TARGET
        $link.WorkingDirectory = $env:AG_FOLDER
        $link.IconLocation = "$($env:AG_ICON),0"
        $link.Description = 'Open the AlgoGuard window'
        $link.Save()
        "made|$path"
    } catch {
        "failed|$place|$($_.Exception.Message)"
    }
}
""".strip()


class SettingsError(ValueError):
    """A value the settings file must not hold; the message is for the person typing it."""


def _lines(path: Path) -> list[str]:
    return path.read_bytes().decode("utf-8-sig").splitlines(keepends=True) if path.exists() else []


def _value(lines: list[str], name: str) -> str:
    for line in lines:
        match = re.match(rf"\s*{re.escape(name)}\s*=(.*)$", line.rstrip("\r\n"))
        if match:
            return match.group(1).strip()
    return ""


def read_settings(folder) -> tuple[str, bool]:
    """The saved project URL and whether a key is saved. The key itself is never returned."""
    lines = _lines(Path(folder) / ".env")
    return _value(lines, URL_NAME), bool(_value(lines, KEY_NAME))


def configured_port(folder) -> int:
    try:
        return int(_value(_lines(Path(folder) / ".env"), "ALGOGUARD_PORT"))
    except ValueError:
        return DEFAULT_PORT


def write_settings(folder, url: str, key: str) -> None:
    """Save the two cloud settings, keeping every other line of ``.env`` as it is."""
    folder, url, key = Path(folder), url.strip(), key.strip()
    if key.startswith("sb_secret_"):
        raise SettingsError("That is a secret key. Enter the publishable key, which starts with "
                            "sb_publishable_.")
    if not url.startswith("https://"):
        raise SettingsError("The project URL starts with https://.")
    if not key.startswith("sb_publishable_"):
        raise SettingsError("The publishable key starts with sb_publishable_.")
    env = folder / ".env"
    lines = _lines(env if env.exists() else folder / ".env.example")
    newline = "\r\n" if any(line.endswith("\r\n") for line in lines) else "\n"
    for name, value in ((URL_NAME, url), (KEY_NAME, key)):
        pattern = re.compile(rf"\s*{re.escape(name)}\s*=")
        for index, line in enumerate(lines):
            if pattern.match(line):
                lines[index] = f"{name}={value}{newline}"
                break
        else:
            if lines and not lines[-1].endswith(("\n", "\r")):
                lines[-1] += newline
            lines.append(f"{name}={value}{newline}")
    temporary = env.with_name(".env.part")
    temporary.write_bytes("".join(lines).encode("utf-8"))
    os.replace(temporary, env)


NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_VERSION_SCRIPT = "import platform; print(platform.python_version())"


@dataclass(frozen=True)
class Check:
    ok: bool
    text: str


@dataclass(frozen=True)
class Status:
    python: Check
    packages: Check
    settings: Check
    npcap: Check
    running: Check

    def rows(self) -> list[tuple[str, Check]]:
        return [("Python", self.python), ("Packages", self.packages),
                ("Settings", self.settings), ("Npcap (live capture)", self.npcap),
                ("AlgoGuard", self.running)]


@dataclass(frozen=True)
class Step:
    label: str
    command: list[str]


def venv_python(folder) -> Path:
    return Path(folder) / "venv" / "Scripts" / "python.exe"


def python_version_of(executable) -> str:
    """The version an interpreter reports, or an empty string if it cannot be run."""
    try:
        result = subprocess.run([str(executable), "-c", _VERSION_SCRIPT], capture_output=True,
                                text=True, timeout=30, creationflags=NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def check_settings(folder) -> tuple[int | None, str]:
    """Run the installation's own settings check: 0 ready, 2 invalid, 3 cloud settings missing."""
    python = venv_python(folder)
    if not python.exists():
        return None, "Run Set up first."
    try:
        result = subprocess.run([str(python), "config.py"], cwd=str(folder), capture_output=True,
                                text=True, timeout=60, creationflags=NO_WINDOW)
    except (OSError, subprocess.SubprocessError) as error:
        return None, f"The settings could not be checked: {error}"
    lines = [line.strip() for line in (result.stdout + result.stderr).splitlines() if line.strip()]
    return result.returncode, lines[-1] if lines else "The settings check gave no message."


def port_in_use(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def python_usable(version: str) -> bool:
    """Whether AlgoGuard runs on this Python: PYTHON_MINIMUM or a later release of its series."""
    series, _, first = PYTHON_MINIMUM.rpartition(".")
    match = re.fullmatch(rf"{re.escape(series)}\.(\d+)", version)
    return match is not None and int(match.group(1)) >= int(first)


def status(folder, *, current_version=None, system_root=None) -> Status:
    """What is ready in this AlgoGuard folder, as five checks for the window."""
    folder = Path(folder)
    version = current_version or platform.python_version()
    usable = python_usable(version)
    python = Check(usable, f"{version} found" if usable
                   else f"AlgoGuard needs Python {PYTHON_MINIMUM} or a later 3.14; this is "
                        f"{version}")
    installed = python_version_of(venv_python(folder)) if venv_python(folder).exists() else ""
    if python_usable(installed):
        packages = Check(True, "Installed")
        code, message = check_settings(folder)
        # config.py's own wording points to the .env file, which is right for the manual route;
        # in the window the place to fix the settings is the Settings button.
        if code == 3:
            settings = Check(False, "Not entered yet: press Settings")
        elif code == 0:
            settings = Check(True, message)
        else:
            settings = Check(False, f"{message} Press Settings to correct it.")
    elif installed:
        packages = Check(False, f"The venv folder was made with Python {installed}. Delete it, "
                                "then press Set up")
        settings = Check(False, "Checked after Set up")
    else:
        packages = Check(False, "Not installed yet: press Set up")
        url, has_key = read_settings(folder)
        settings = Check(False, "Entered; checked after Set up" if url and has_key
                         else "Not entered yet: press Settings")
    found = npcap_found(system_root)
    npcap = Check(found, "Found" if found
                  else "Not found: live capture needs it (press Install Npcap); replays work "
                       "without it")
    port = configured_port(folder)
    listening = port_in_use(port)
    running = Check(listening,
                    f"Running on http://127.0.0.1:{port}" if listening else "Not running")
    return Status(python, packages, settings, npcap, running)


def setup_steps(folder, base_python=None) -> list[Step]:
    """The commands SETUP_ALGOGUARD.cmd runs, minus the ones already done."""
    base = str(base_python or Path(sys.executable).with_name("python.exe"))
    python = venv_python(folder)
    steps = []
    if not (python.exists() and python_usable(python_version_of(python))):
        steps.append(Step("Creating the Python environment", [base, "-m", "venv", "venv"]))
    steps.append(Step("Installing AlgoGuard's Python packages (a few minutes the first time)",
                      [str(python), "-m", "pip", "install", "--disable-pip-version-check",
                       "-r", "requirements.txt"]))
    return steps


def start_command(folder) -> list[str]:
    return [str(venv_python(folder)), "app.py"]


def running_url(line: str) -> str | None:
    match = re.search(r"Running on (http://[\w.\-:\[\]]+)", line)
    return match.group(1) if match else None


def opening_browser(url: str, *, ready: bool = False) -> str:
    """What the window says as it opens the browser. The address is spelled out because Windows
    opens nothing on an account whose browser is not set up yet (TC-17.W2, 2026-11-19)."""
    lead = "AlgoGuard is ready. Opening your browser..." if ready else (
        "Opening AlgoGuard in your browser...")
    return f"{lead} If its page does not appear, open your browser yourself and go to {url}"


def next_step(state: Status) -> str | None:
    """The first run's next action: "set_up", "settings" or "start"; None when there is none."""
    if not state.python.ok or state.running.ok:
        return None
    if not state.packages.ok:
        return "set_up"
    if not state.settings.ok:
        return "settings"
    return "start"


def npcap_found(system_root=None) -> bool:
    root = system_root or os.environ.get("SystemRoot", r"C:\Windows")
    return (Path(root) / "System32" / "Npcap" / "wpcap.dll").exists()


class DownloadError(Exception):
    """A download that failed or was refused; the message is for the person at the window."""


def download_verified(url: str, sha256: str, destination, *, opener=None,
                      max_bytes: int = MAX_DOWNLOAD_BYTES) -> Path:
    """Download ``url`` to ``destination``, keeping it only if its SHA-256 is ``sha256``.

    Nothing is left behind when a download fails or differs, so a partial or different file can
    never be run. Only https addresses are accepted.
    """
    if not url.startswith("https://"):
        raise DownloadError("Only https downloads are allowed.")
    destination = Path(destination)
    partial = destination.with_name(destination.name + ".part")
    digest, size = hashlib.sha256(), 0
    try:
        with ((opener or urllib.request.urlopen)(url, timeout=60) as response,
              open(partial, "wb") as output):
            while chunk := response.read(1 << 16):
                size += len(chunk)
                if size > max_bytes:
                    raise DownloadError("The download is larger than expected, so it was "
                                        "stopped.")
                digest.update(chunk)
                output.write(chunk)
    except DownloadError:
        partial.unlink(missing_ok=True)
        raise
    except (OSError, ValueError, http.client.HTTPException) as error:
        partial.unlink(missing_ok=True)
        raise DownloadError("The download did not finish. Check the internet connection and try "
                            f"again ({error}).") from error
    if digest.hexdigest() != sha256.lower():
        partial.unlink(missing_ok=True)
        raise DownloadError("The downloaded file is not the expected one, so it was deleted and "
                            "nothing was run.")
    os.replace(partial, destination)
    return destination


def download_npcap(folder=None, *, opener=None) -> Path:
    """Npcap's official installer, checked against its pinned SHA-256, saved in ``folder``."""
    target = Path(folder or tempfile.gettempdir()) / f"AlgoGuard-npcap-{NPCAP_VERSION}.exe"
    try:
        return download_verified(NPCAP_URL, NPCAP_SHA256, target, opener=opener)
    except DownloadError as error:
        raise DownloadError(f"{error} You can also install Npcap from {NPCAP_PAGE}.") from error


def own_taskbar_button() -> bool:
    """Give the window its own taskbar button, which shows the AlgoGuard logo. Without this,
    Windows groups the window under pythonw.exe and shows Python's icon. Call it before the first
    window opens. False where Windows offers no such call; the window works either way."""
    try:
        return ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID) == 0
    except (AttributeError, OSError):
        return False


def shortcuts_made(folder) -> bool:
    return (Path(folder) / SHORTCUTS_MARKER).is_file()


def make_shortcuts(folder, *, desktop=None, run=None) -> str:
    """Make the "AlgoGuard" shortcut with the logo in ``folder`` and on the Desktop (``desktop``
    only in tests). Returns the line for the window's log and never raises: AlgoGuard works
    without the shortcuts. The marker is written once a shortcut exists, so the window does not
    try again each time it opens."""
    folder = Path(folder).resolve()
    icon = folder / LOGO_ICON
    failed = ("The AlgoGuard shortcuts could not be made ({}). Open ALGOGUARD.cmd in the "
              "AlgoGuard folder as before.")
    if not icon.is_file():
        return failed.format(f"{LOGO_ICON} is missing")
    env = {**os.environ, "AG_FOLDER": str(folder), "AG_TARGET": str(folder / "ALGOGUARD.cmd"),
           "AG_ICON": str(icon)}
    if desktop is not None:
        env["AG_DESKTOP"] = str(desktop)
    powershell = Path(os.environ.get("SystemRoot", r"C:\Windows"), "System32",
                      "WindowsPowerShell", "v1.0", "powershell.exe")
    command = [str(powershell), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
               "-Command", SHORTCUT_SCRIPT]
    try:
        result = (run or subprocess.run)(command, capture_output=True, text=True,
                                         encoding="utf-8", errors="replace", timeout=60, env=env,
                                         creationflags=NO_WINDOW)
    except (OSError, subprocess.SubprocessError) as error:
        return failed.format(error)
    outcome: dict[str, list[str]] = {"made": [], "taken": [], "failed": []}
    for line in (result.stdout or "").splitlines():
        kind, _, rest = line.strip().partition("|")
        if kind in outcome:
            outcome[kind].append(rest)
    made, taken, problems = outcome["made"], outcome["taken"], outcome["failed"]
    if not made and not taken:
        reason = problems[0].partition("|")[2] if problems else "Windows gave no answer"
        return failed.format(reason)
    (folder / SHORTCUTS_MARKER).write_text(
        "The AlgoGuard window made its shortcuts here; delete this file to have them made "
        "again.\n", encoding="utf-8")
    if len(made) == 2:
        return "Added AlgoGuard shortcuts with the logo: in this folder and on the Desktop."
    text = "Added an AlgoGuard shortcut with the logo in this folder."
    if taken:
        text += (" The Desktop already has an AlgoGuard shortcut that opens another AlgoGuard "
                 "folder, so it was left as it is.")
    elif problems:
        text += f" The Desktop shortcut could not be made ({problems[-1].partition('|')[2]})."
    return text


def run_as_administrator(program, parameters: str = "", folder=None) -> bool:
    """Start ``program`` with administrator rights. Windows asks the person first."""
    result = ctypes.windll.shell32.ShellExecuteW(None, "runas", str(program), parameters or None,
                                                 str(folder) if folder else None, 1)
    return result > 32
