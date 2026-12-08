"""Patch updates for the AlgoGuard window (release 0.11).

Standard library only: the window runs on the computer's own Python, not AlgoGuard's environment.
The window asks GitHub which release main holds; when it is newer than this folder's, Update
downloads only the files that differ, each checked against git's own fingerprint, keeps a copy of
every file it replaces, swaps them in, and reinstalls packages only when their lists changed. A
journal lets the next window put the old files back if the computer stopped in the middle.
Settings, data and the Python environment are never touched: no update may write there.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

REPOSITORY = "AlgoGuard-CSThesis/AlgoGuard"
BRANCH = "main"
API = f"https://api.github.com/repos/{REPOSITORY}"
RAW = f"https://raw.githubusercontent.com/{REPOSITORY}"
USER_AGENT = "AlgoGuard-updater"
# Test evidence and research data: the running app reads neither, so updates leave them as the
# ZIP gave them and stay small.
SKIPPED = ("test-results/", "research/")
# The respondent's own things. Git ignores them, so the file list never holds them; this makes
# sure a mistake on main could not write there either.
PROTECTED = (".git/", "venv/", "database/", "captures/", "uploads/", "saved_models/", "reports/",
             "backups/")
RESERVED = frozenset({"con", "prn", "aux", "nul", *(f"com{n}" for n in range(1, 10)),
                      *(f"lpt{n}" for n in range(1, 10))})
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_FILES = 2000
MAX_LIST_BYTES = 8 * 1024 * 1024
CHECK_TIMEOUT, DOWNLOAD_TIMEOUT = 10, 60
LOCK_STALE_SECONDS = 30 * 60
BACKUPS = "backups"
MANIFEST = "update-manifest.json"
LOCK = "update.lock"
_RELEASE = re.compile(r'^RELEASE\s*=\s*"(\d+(?:\.\d+){1,3})"\s*$', re.MULTILINE)
_PYTHON_MINIMUM = re.compile(r'^PYTHON_MINIMUM\s*=\s*"(\d+\.\d+\.\d+)"\s*$', re.MULTILINE)
_SHA = re.compile(r"[0-9a-f]{40}")


class UpdateError(Exception):
    """An update that could not be checked or done; the message is for the person at the window."""


class RateLimited(UpdateError):
    """GitHub answers 60 requests an hour per internet address without an account."""


@dataclass(frozen=True)
class Release:
    version: str
    commit: str


@dataclass(frozen=True)
class UpdateState:
    kind: str  # "current", "available", "unchecked", "git" or "package"
    text: str
    release: Release | None = None

    @property
    def ok(self) -> bool:
        return self.kind not in ("available", "package")


def release_of(text: str) -> str:
    match = _RELEASE.search(text)
    return match.group(1) if match else ""


def installed_release(folder) -> str:
    """This folder's release, read as text: the window cannot import AlgoGuard's code."""
    try:
        return release_of((Path(folder) / "app_version.py").read_text(encoding="utf-8"))
    except OSError:
        return ""


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def is_newer(candidate: str, installed: str) -> bool:
    """Part by part, so 0.10.0 is newer than 0.9.0; an unreadable number is never newer."""
    try:
        return version_key(candidate) > version_key(installed)
    except ValueError:
        return False


def git_blob_hash(data: bytes) -> str:
    """Git's fingerprint of a file: SHA-1 of "blob <size>", a zero byte and the content."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise urllib.error.HTTPError(newurl, code, "a redirect away from https", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_HttpsOnly)


def fetch(url: str, *, timeout: float, limit: int) -> bytes:
    """GET one address of AlgoGuard's repository; nothing else may be asked."""
    if not url.startswith((API + "/", RAW + "/")):
        raise UpdateError("Updates come only from AlgoGuard's GitHub repository.")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            data = response.read(limit + 1)
    except urllib.error.HTTPError as error:
        if error.code == 429 or (error.code == 403
                                 and error.headers.get("X-RateLimit-Remaining") == "0"):
            raise RateLimited("GitHub is limiting requests from this internet address. Try "
                              "again in an hour.") from error
        raise UpdateError(f"GitHub answered {error.code}. Try again later.") from error
    except (OSError, ValueError, http.client.HTTPException) as error:
        raise UpdateError("No answer from GitHub. Check the internet connection and try "
                          "again.") from error
    if len(data) > limit:
        raise UpdateError("GitHub sent more than expected, so the update was stopped.")
    return data


def _json(data: bytes) -> dict:
    try:
        value = json.loads(data)
    except ValueError:
        value = None
    if not isinstance(value, dict):
        raise UpdateError("GitHub's answer could not be read. Try again later.")
    return value


def latest_release(get=None) -> Release:
    """The commit main points at, and the release number in that commit's own app_version.py."""
    get = get or fetch
    ref = _json(get(f"{API}/git/ref/heads/{BRANCH}", timeout=CHECK_TIMEOUT, limit=64 * 1024))
    commit = str((ref.get("object") or {}).get("sha", ""))
    if not _SHA.fullmatch(commit):
        raise UpdateError("GitHub's answer could not be read. Try again later.")
    text = get(f"{RAW}/{commit}/app_version.py", timeout=CHECK_TIMEOUT, limit=64 * 1024)
    version = release_of(text.decode("utf-8", "replace"))
    if not version:
        raise UpdateError("GitHub's copy of AlgoGuard has no release number.")
    return Release(version, commit)


def update_state(folder, get=None) -> UpdateState:
    """What the window's Updates row says. Never raises: a failed check is shown, not thrown."""
    folder = Path(folder)
    if (folder / ".git").exists():
        return UpdateState("git", "This copy is a git clone: update it with git")
    if (folder / "BUILD").is_file():
        return UpdateState("package", "This is an older AlgoGuard package: download AlgoGuard "
                                      "from GitHub once")
    installed = installed_release(folder)
    if not installed:
        return UpdateState("unchecked", "Not checked: this folder has no release number")
    try:
        release = latest_release(get)
    except RateLimited:
        return UpdateState("unchecked", "Not checked: GitHub is busy; it is asked again the next "
                                        "time this window opens")
    except UpdateError:
        return UpdateState("unchecked", "Not checked: no answer from GitHub")
    if is_newer(release.version, installed):
        return UpdateState("available", f"{release.version} available (you have {installed}): "
                                        "press Update", release)
    return UpdateState("current", f"Up to date ({installed})")
