"""Patch updates for the AlgoGuard window (release 0.11).

Standard library only: the window runs on the computer's own Python, not AlgoGuard's environment.
The window asks GitHub which release main holds; when it is newer than this folder's, Update
downloads only the files that differ, each checked against git's own fingerprint, keeps a copy of
every file it replaces, swaps them in, and reinstalls packages only when their lists changed. A
journal lets the next window put the old files back if the computer stopped in the middle.
Settings, data and the Python environment are never touched: no update may write there.
"""
from __future__ import annotations

import ctypes
import hashlib
import http.client
import json
import os
import platform
import re
import shutil
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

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
PROTECTED = (".git/", "venv/", ".algoguard/", "database/", "captures/", "uploads/",
             "saved_models/", "reports/", "backups/")
# Main keeps those folders with an empty marker (database/.gitkeep, reports/.gitignore...). The
# ZIP gave them; an update leaves them as they are and never writes there.
MARKERS = (".gitkeep", ".gitignore")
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
        return UpdateState("package", "This copy is an AlgoGuard package: download AlgoGuard "
                                      "from GitHub once to get updates")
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


@dataclass(frozen=True)
class TreeFile:
    path: str
    blob: str
    size: int


@dataclass(frozen=True)
class Plan:
    release: Release
    installed: str
    changed: tuple[TreeFile, ...]
    removed: tuple[str, ...]
    tracked: tuple[str, ...]  # every file the release installs; the manifest after the update
    packages: bool

    @property
    def download_bytes(self) -> int:
        return sum(item.size for item in self.changed)


def crlf(path: str) -> bool:
    """.gitattributes gives *.cmd CRLF endings, as GitHub's ZIP has them."""
    return path.lower().endswith(".cmd")


def local_blob_hash(path: Path, windows_endings: bool) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    return git_blob_hash(data.replace(b"\r\n", b"\n") if windows_endings else data)


def check_path(path: str) -> None:
    """Refuse a path AlgoGuard will not write: outside the folder, odd on Windows, or where the
    respondent's own settings and data are."""
    parts = path.split("/")
    first = parts[0].lower()
    bad = (not path or "\\" in path or ":" in path or path.startswith("/")
           or any(ord(char) < 32 for char in path)
           or any(part in ("", ".", "..") or part != part.rstrip(" .") for part in parts)
           or any(part.split(".")[0].lower() in RESERVED for part in parts)
           or path.lower().startswith(PROTECTED)
           or first in {name.rstrip("/") for name in PROTECTED}
           or (first.startswith(".env") and not first.endswith(".example")))
    if bad:
        raise UpdateError(f"GitHub's file list holds a path AlgoGuard will not write ({path!r}), "
                          "so the update was stopped.")


def _marker(path: str) -> bool:
    folder, _, name = path.partition("/")
    return f"{folder}/" in PROTECTED and name in MARKERS


def files_of(entries) -> list[TreeFile]:
    """The files an update installs, from GitHub's file list. Anything AlgoGuard will not
    write stops the whole update: no file is changed then."""
    files = []
    for entry in entries:
        kind, path = entry.get("type"), str(entry.get("path", ""))
        if kind == "tree" or path.startswith(SKIPPED) or _marker(path):
            continue
        if kind != "blob" or entry.get("mode") not in ("100644", "100755"):
            raise UpdateError("GitHub's file list holds something other than a plain file "
                              f"({path!r}), so the update was stopped.")
        check_path(path)
        blob, size = str(entry.get("sha", "")), entry.get("size")
        if not _SHA.fullmatch(blob) or type(size) is not int or not 0 <= size <= MAX_FILE_BYTES:
            raise UpdateError(f"{path} is too large or unreadable in GitHub's file list, so the "
                              "update was stopped.")
        files.append(TreeFile(path, blob, size))
    if len(files) > MAX_FILES:
        raise UpdateError("GitHub's file list is longer than expected, so the update was "
                          "stopped.")
    lowered = [item.path.lower() for item in files]
    if len(set(lowered)) != len(lowered):
        raise UpdateError("Two files in GitHub's list differ only in capitals, which Windows "
                          "cannot keep apart, so the update was stopped.")
    return files


def _manifest(folder: Path) -> list[str]:
    try:
        value = json.loads((folder / BACKUPS / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    files = value.get("files") if isinstance(value, dict) else None
    return [path for path in files if isinstance(path, str)] if isinstance(files, list) else []


def plan_update(folder, release: Release, get=None) -> Plan:
    """Which files of ``release`` differ from this folder's, and which files an earlier update
    installed that the release no longer has. Reads only; changes nothing."""
    get = get or fetch
    folder = Path(folder)
    commit = _json(get(f"{API}/git/commits/{release.commit}", timeout=CHECK_TIMEOUT,
                       limit=256 * 1024))
    tree_sha = str((commit.get("tree") or {}).get("sha", ""))
    if not _SHA.fullmatch(tree_sha):
        raise UpdateError("GitHub's answer could not be read. Try again later.")
    tree = _json(get(f"{API}/git/trees/{tree_sha}?recursive=1", timeout=DOWNLOAD_TIMEOUT,
                     limit=MAX_LIST_BYTES))
    if tree.get("truncated"):
        raise UpdateError("GitHub sent only part of the file list, so the update was stopped.")
    files = files_of(tree.get("tree") or [])
    changed = tuple(item for item in files
                    if local_blob_hash(folder / item.path, crlf(item.path)) != item.blob)
    if sum(item.size for item in changed) > MAX_TOTAL_BYTES:
        raise UpdateError("The update is larger than expected, so it was stopped.")
    tracked = {item.path for item in files}
    removed = []
    for path in _manifest(folder):
        if path in tracked or path.startswith(SKIPPED):
            continue
        try:
            check_path(path)
        except UpdateError:
            continue  # never remove what an update may not write
        if (folder / path).is_file():
            removed.append(path)
    packages = any(PurePosixPath(item.path).name.lower().startswith("requirements")
                   for item in changed)
    return Plan(release, installed_release(folder), changed, tuple(sorted(removed)),
                tuple(sorted(tracked)), packages)


def update_question(plan: Plan) -> str:
    """The one question the window asks before an update."""
    size = plan.download_bytes
    amount = (f"{size / 1024 / 1024:.1f} MB" if size >= 1024 * 1024
              else f"{max(1, round(size / 1024))} KB")
    count = len(plan.changed)
    files = (f"{count} program file{'s' if count != 1 else ''} ({amount}) "
             f"{'is' if count == 1 else 'are'} updated")
    removed = f", {len(plan.removed)} removed" if plan.removed else ""
    packages = (" Its Python packages are updated too (a few minutes)." if plan.packages
                else "")
    return (f"AlgoGuard stops, {files}{removed}, and your settings, data and Python environment "
            f"are kept.{packages}\n\nUpdate to {plan.release.version} now?")


def python_ok(minimum: str, version: str | None = None) -> bool:
    """Whether ``version`` (this Python by default) is ``minimum`` or a later release of the same
    series, the rule launcher_core.python_usable applies."""
    try:
        want, have = version_key(minimum), version_key(version or platform.python_version())
    except ValueError:
        return False
    return have[:2] == want[:2] and have >= want


def required_python(folder, staging: Path) -> str:
    """The Python the new release asks for: its launcher_core.py's PYTHON_MINIMUM."""
    for source in (staging / "launcher_core.py", Path(folder) / "launcher_core.py"):
        try:
            match = _PYTHON_MINIMUM.search(source.read_text(encoding="utf-8"))
        except OSError:
            continue
        if match:
            return match.group(1)
    return ""


def _update_folder(folder, version: str) -> Path:
    return Path(folder) / BACKUPS / f"update-{version}"


def download(folder, plan: Plan, get=None) -> Path:
    """Every changed file into backups/update-<release>/new, each checked against its
    fingerprint. On any failure the staging folder is deleted: nothing was replaced."""
    get = get or fetch
    staging = _update_folder(folder, plan.release.version) / "new"
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True)
    try:
        for item in plan.changed:
            url = f"{RAW}/{plan.release.commit}/{urllib.parse.quote(item.path)}"
            data = get(url, timeout=DOWNLOAD_TIMEOUT, limit=MAX_FILE_BYTES)
            if git_blob_hash(data) != item.blob:
                raise UpdateError(f"{item.path} did not match GitHub's fingerprint, so the "
                                  "update was stopped and nothing was replaced.")
            if crlf(item.path):
                data = data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
            target = staging / item.path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return staging


def _write_json(path: Path, value) -> None:
    """Whole or not at all: a half-written journal could not be trusted."""
    partial = path.with_name(path.name + ".part")
    partial.write_text(json.dumps(value, indent=1), encoding="utf-8")
    os.replace(partial, path)


def _read_json(path: Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} is not a JSON object")
    return value


def apply_update(folder, plan: Plan, staging: Path) -> Path:
    """Back up every file to be replaced or removed, then move the new ones in. The journal is
    written first, so a stop at any point can be undone; returns the journal."""
    folder = Path(folder)
    for item in plan.changed:
        if (folder / item.path).exists() and not (folder / item.path).is_file():
            raise UpdateError(f"{item.path} is a folder on this computer, so the update was "
                              "stopped and nothing was replaced.")
    base, old = staging.parent, staging.parent / "old"
    shutil.rmtree(old, ignore_errors=True)
    replaced = [item.path for item in plan.changed if (folder / item.path).is_file()]
    added = [item.path for item in plan.changed if not (folder / item.path).exists()]
    removed = [path for path in plan.removed if (folder / path).is_file()]
    journal = base / "journal.json"
    _write_json(journal, {"from": plan.installed, "to": plan.release.version,
                          "commit": plan.release.commit, "replaced": replaced, "added": added,
                          "removed": removed, "packages": False, "state": "swapping"})
    try:
        for path in replaced + removed:
            saved = old / path
            saved.parent.mkdir(parents=True, exist_ok=True)
            partial = saved.with_name(saved.name + ".part")
            shutil.copy2(folder / path, partial)
            os.replace(partial, saved)  # a backup is whole or absent
        for path in replaced + added:
            destination = folder / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            os.replace(staging / path, destination)
        for path in removed:
            (folder / path).unlink()
    except OSError as error:
        roll_back(folder, journal)
        raise UpdateError(f"The files could not be replaced ({error}), so the previous version "
                          "was put back.") from error
    return journal


def mark_packages(journal: Path) -> None:
    """Record that pip has started, so an undo knows the packages may have moved too."""
    record = _read_json(journal)
    record["packages"] = True
    _write_json(journal, record)


def roll_back(folder, journal: Path) -> dict:
    """Put back every backed-up file and delete the added ones; safe to run twice."""
    folder = Path(folder)
    record = _read_json(journal)
    old = journal.parent / "old"
    for path in record.get("added", []):
        check_path(path)
        (folder / path).unlink(missing_ok=True)
    for path in record.get("replaced", []) + record.get("removed", []):
        check_path(path)
        saved = old / path
        if saved.is_file():  # no backup: that file was never touched
            (folder / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(saved, folder / path)
    record["state"] = "restored"
    _write_json(journal, record)
    return record


def finish_update(folder, plan: Plan, journal: Path) -> None:
    """Remember what this release installed, close the journal, keep one update's backup."""
    folder = Path(folder)
    _write_json(folder / BACKUPS / MANIFEST, {"release": plan.release.version,
                                              "commit": plan.release.commit,
                                              "files": list(plan.tracked)})
    record = _read_json(journal)
    record["state"] = "done"
    _write_json(journal, record)
    shutil.rmtree(journal.parent / "new", ignore_errors=True)
    for other in (folder / BACKUPS).glob("update-*"):
        if other.is_dir() and other != journal.parent:
            shutil.rmtree(other, ignore_errors=True)


def recover(folder) -> str | None:
    """When the window opens: undo an update the computer stopped in the middle."""
    for journal in sorted((Path(folder) / BACKUPS).glob("update-*/journal.json")):
        try:
            if _read_json(journal).get("state") != "swapping":
                continue
        except (OSError, ValueError):
            continue
        record = roll_back(folder, journal)
        text = ("The last update did not finish, so AlgoGuard was put back to "
                f"{record.get('from') or 'the previous version'}.")
        if record.get("packages"):
            text += " Press Set up to put its Python packages back as well."
        return text
    return None


def _process_alive(pid: int) -> bool:
    """Whether a process still runs; never os.kill, which ends a process on Windows."""
    if os.name != "nt":
        return True  # the lock's age decides there
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return False
    try:
        code = ctypes.c_ulong()
        return bool(kernel32.GetExitCodeProcess(handle, ctypes.byref(code))) and code.value == 259
    finally:
        kernel32.CloseHandle(handle)


def _stale(lock: Path) -> bool:
    try:
        record = _read_json(lock)
        pid, started = int(record["pid"]), float(record["time"])
    except (OSError, ValueError, KeyError, TypeError):
        return True
    return time.time() - started > LOCK_STALE_SECONDS or not _process_alive(pid)


def take_lock(folder) -> Path:
    """One window updates a folder at a time; a lock left by a crash expires."""
    lock = Path(folder) / BACKUPS / LOCK
    lock.parent.mkdir(exist_ok=True)
    for _ in range(2):
        try:
            handle = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            if not _stale(lock):
                break
            lock.unlink(missing_ok=True)
            continue
        with os.fdopen(handle, "w", encoding="utf-8") as output:
            json.dump({"pid": os.getpid(), "time": time.time()}, output)
        return lock
    raise UpdateError("Another AlgoGuard window is updating this folder.")


def release_lock(folder) -> None:
    (Path(folder) / BACKUPS / LOCK).unlink(missing_ok=True)
