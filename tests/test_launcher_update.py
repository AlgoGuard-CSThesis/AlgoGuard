"""Release 0.11: patch updates in the AlgoGuard window (launcher_update.py), against a fake
GitHub that answers the update's few kinds of request."""
import json
import subprocess
import urllib.parse
from pathlib import Path

import pytest

import launcher_update as update

A, B, C = "a" * 40, "b" * 40, "c" * 40


def version_file(release):
    return f'"""Version."""\n\nRELEASE = "{release}"\n'.encode()


def tree_sha(commit):
    return update.git_blob_hash(commit.encode())


class FakeGitHub:
    """main points at one commit; each commit has files (repository content, LF endings)."""

    def __init__(self, main):
        self.main, self.trees, self.blobs, self.asked = main, {}, {}, []
        self.refuse: Exception | None = None

    def add(self, commit, files):
        self.trees[commit] = [(path, update.git_blob_hash(data), len(data), "100644")
                              for path, data in files.items()]
        self.blobs.update({update.git_blob_hash(data): data for data in files.values()})
        return self

    def __call__(self, url, *, timeout, limit):
        self.asked.append(url)
        if self.refuse:
            raise self.refuse
        if url == f"{update.API}/git/ref/heads/main":
            return json.dumps({"object": {"sha": self.main, "type": "commit"}}).encode()
        if url.startswith(f"{update.API}/git/commits/"):
            return json.dumps({"tree": {"sha": tree_sha(url.rsplit("/", 1)[1])}}).encode()
        if url.startswith(f"{update.API}/git/trees/"):
            sha = url.rsplit("/", 1)[1].split("?")[0]
            [commit] = [name for name in self.trees if tree_sha(name) == sha]
            entries = [{"path": path, "mode": mode, "type": "blob", "sha": blob, "size": size}
                       for path, blob, size, mode in self.trees[commit]]
            return json.dumps({"sha": sha, "truncated": False, "tree": entries}).encode()
        commit, path = url[len(update.RAW) + 1:].split("/", 1)
        for name, blob, _, _ in self.trees[commit]:
            if name == urllib.parse.unquote(path):
                return self.blobs[blob]
        raise update.UpdateError("GitHub answered 404. Try again later.")


def installed(folder, files):
    """A folder as GitHub's ZIP gives it: .cmd files with CRLF."""
    for path, data in files.items():
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data.replace(b"\n", b"\r\n") if path.endswith(".cmd") else data)
    return folder


def test_git_blob_hash_is_gits_own():
    for data in (b"", b"hello\n", bytes(range(256)) * 9):
        made = subprocess.run(["git", "hash-object", "--stdin"], input=data,
                              capture_output=True, check=True)
        assert update.git_blob_hash(data) == made.stdout.decode().strip()


@pytest.mark.parametrize(("candidate", "installed_", "newer"), [
    ("0.11.0", "0.10.0", True), ("0.10.0", "0.9.0", True), ("0.11.1", "0.11.0", True),
    ("0.11.0", "0.11.0", False), ("0.10.0", "0.11.0", False), ("1.0", "0.99.9", True),
    ("0.11.x", "0.10.0", False), ("", "0.10.0", False)])
def test_only_a_higher_release_number_is_newer(candidate, installed_, newer):
    assert update.is_newer(candidate, installed_) is newer


def test_the_installed_release_is_read_from_app_version_py(tmp_path):
    assert update.installed_release(tmp_path) == ""
    (tmp_path / "app_version.py").write_bytes(version_file("0.11.0"))
    assert update.installed_release(tmp_path) == "0.11.0"


def test_the_latest_release_is_mains_commit_and_its_own_release_number():
    github = FakeGitHub(B).add(B, {"app_version.py": version_file("0.11.1")})
    assert update.latest_release(github) == update.Release("0.11.1", B)
    assert github.asked == [f"{update.API}/git/ref/heads/main", f"{update.RAW}/{B}/app_version.py"]


def test_the_updates_row_says_what_to_do(tmp_path):
    installed(tmp_path, {"app_version.py": version_file("0.11.0")})
    github = FakeGitHub(B).add(B, {"app_version.py": version_file("0.11.1")})
    state = update.update_state(tmp_path, github)
    assert (state.kind, state.text, state.ok) == (
        "available", "0.11.1 available (you have 0.11.0): press Update", False)
    assert state.release == update.Release("0.11.1", B)
    # A commit that only adds records keeps the release number: nothing is offered.
    same = FakeGitHub(C).add(C, {"app_version.py": version_file("0.11.0")})
    assert update.update_state(tmp_path, same).text == "Up to date (0.11.0)"


def test_no_answer_and_rate_limits_are_shown_quietly(tmp_path):
    installed(tmp_path, {"app_version.py": version_file("0.11.0")})
    github = FakeGitHub(B)
    github.refuse = update.UpdateError("No answer from GitHub.")
    assert update.update_state(tmp_path, github).text == "Not checked: no answer from GitHub"
    github.refuse = update.RateLimited("busy")
    assert update.update_state(tmp_path, github).kind == "unchecked"


def test_git_clones_and_old_packages_are_never_updated(tmp_path):
    installed(tmp_path, {"app_version.py": version_file("0.11.0")})
    github = FakeGitHub(B).add(B, {"app_version.py": version_file("0.11.1")})
    (tmp_path / "BUILD").write_text("0.8.1+73bb830")
    assert update.update_state(tmp_path, github).kind == "package"
    (tmp_path / ".git").mkdir()
    assert update.update_state(tmp_path, github).text == (
        "This copy is a git clone: update it with git")
    assert github.asked == []


def test_fetch_asks_only_algoguards_repository():
    with pytest.raises(update.UpdateError, match="only from AlgoGuard's GitHub repository"):
        update.fetch("https://example.com/x", timeout=1, limit=10)
    with pytest.raises(update.UpdateError):
        update.fetch(f"http://api.github.com/repos/{update.REPOSITORY}/git/ref/heads/main",
                     timeout=1, limit=10)


RELEASE_B = {
    "app_version.py": version_file("0.11.1"),
    "app.py": b"print('new')\n",
    "ALGOGUARD.cmd": b"@echo off\necho new\n",
    "requirements.txt": b"flask==3.1.2\n",
    "templates/new.html": b"<p>new</p>\n",
    "test-results/evidence.txt": b"evidence\n",
    "research/data.csv": b"a,b\n",
    ".env.example": b"NEXT_PUBLIC_SUPABASE_URL=\n",
}
RELEASE_A = {**RELEASE_B, "app_version.py": version_file("0.11.0"), "app.py": b"print('old')\n",
             "ALGOGUARD.cmd": b"@echo off\necho old\n", "docs/gone.md": b"old doc\n"}
del RELEASE_A["templates/new.html"]


def test_only_files_that_differ_are_planned_and_cmd_endings_count_as_git_does(tmp_path):
    installed(tmp_path, RELEASE_A)
    github = FakeGitHub(B).add(B, RELEASE_B)
    plan = update.plan_update(tmp_path, update.Release("0.11.1", B), github)
    assert [item.path for item in plan.changed] == [
        "app_version.py", "app.py", "ALGOGUARD.cmd", "templates/new.html"]
    assert plan.installed == "0.11.0" and plan.packages is False
    assert plan.removed == ()  # a ZIP install has no list of what an update installed
    assert not {"test-results/evidence.txt", "research/data.csv"} & set(plan.tracked)
    assert plan.download_bytes == sum(len(RELEASE_B[item.path]) for item in plan.changed)
    # The .cmd that did not change is not planned, although the folder has it with CRLF.
    same = FakeGitHub(B).add(B, {**RELEASE_B, "ALGOGUARD.cmd": RELEASE_A["ALGOGUARD.cmd"]})
    assert "ALGOGUARD.cmd" not in [item.path for item in update.plan_update(
        tmp_path, update.Release("0.11.1", B), same).changed]


def test_a_changed_package_list_reinstalls_packages(tmp_path):
    installed(tmp_path, RELEASE_A)
    github = FakeGitHub(B).add(B, {**RELEASE_B, "requirements.txt": b"flask==3.2.0\n"})
    assert update.plan_update(tmp_path, update.Release("0.11.1", B), github).packages is True


def test_files_an_earlier_update_installed_and_the_release_dropped_are_removed(tmp_path):
    installed(tmp_path, RELEASE_A)
    (tmp_path / "backups").mkdir()
    (tmp_path / "backups" / update.MANIFEST).write_text(json.dumps(
        {"files": ["docs/gone.md", "app.py", "venv/x.py", "../outside.txt", "research/data.csv"]}))
    github = FakeGitHub(B).add(B, RELEASE_B)
    plan = update.plan_update(tmp_path, update.Release("0.11.1", B), github)
    assert plan.removed == ("docs/gone.md",)


@pytest.mark.parametrize("path", [
    "../x.py", "/etc/x", "C:/x.py", "a\\b.py", "a//b.py", "./a.py", "venv/Lib/x.py",
    "database/algoguard.db", ".env", ".env.local", "backups/x", ".git/config", "con.txt",
    "docs/nul", "name. ", "trail.", "saved_models/m.joblib", "reports/r.pdf", "captures/c.pcap",
    "uploads/u.csv", "tab\there.py", "database/sub/.gitkeep", "reports/.gitkeep.py",
    ".algoguard/outbox.db", ".ALGOGUARD/x"])
def test_paths_algoguard_will_not_write_stop_the_whole_update(tmp_path, path):
    installed(tmp_path, RELEASE_A)
    github = FakeGitHub(B).add(B, {**RELEASE_B, path: b"x"})
    with pytest.raises(update.UpdateError, match="will not write"):
        update.plan_update(tmp_path, update.Release("0.11.1", B), github)
    assert (tmp_path / "app.py").read_bytes() == RELEASE_A["app.py"]


def test_the_empty_folder_markers_main_keeps_in_the_respondents_folders_are_left_alone(tmp_path):
    installed(tmp_path, {**RELEASE_A, "database/.gitignore": b"*\n"})
    markers = {"database/.gitkeep": b"", "database/.gitignore": b"*\n!.gitkeep\n",
               "captures/.gitkeep": b"", "reports/.gitignore": b"*\n"}
    github = FakeGitHub(B).add(B, {**RELEASE_B, **markers})
    plan = update.plan_update(tmp_path, update.Release("0.11.1", B), github)
    assert not set(markers) & ({item.path for item in plan.changed} | set(plan.tracked))
    assert (tmp_path / "database" / ".gitignore").read_bytes() == b"*\n"


def test_every_file_this_commit_holds_passes_the_rules():
    """A path the rules refuse would stop every respondent's update, so main must hold none."""
    root = Path(update.__file__).resolve().parent
    try:
        listing = subprocess.run(["git", "-C", str(root), "ls-tree", "-r", "-l", "-z", "HEAD"],
                                 capture_output=True, check=True).stdout.decode()
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("not a git checkout")
    entries = []
    for line in filter(None, listing.split("\0")):
        meta, path = line.split("\t", 1)
        mode, kind, blob, size = meta.split()
        entries.append({"path": path, "mode": mode, "type": kind, "sha": blob,
                        "size": int(size) if size.isdigit() else size})
    paths = {item.path for item in update.files_of(entries)}
    assert {"app_version.py", "launcher_update.py", "ALGOGUARD.cmd"} <= paths
    assert not any(path.startswith(update.SKIPPED) for path in paths)


def test_links_submodules_case_twins_and_oversized_lists_are_refused(tmp_path, monkeypatch):
    installed(tmp_path, RELEASE_A)
    release = update.Release("0.11.1", B)
    github = FakeGitHub(B).add(B, RELEASE_B)
    github.trees[B].append(("link", "d" * 40, 4, "120000"))
    with pytest.raises(update.UpdateError, match="other than a plain file"):
        update.plan_update(tmp_path, release, github)
    github = FakeGitHub(B).add(B, {**RELEASE_B, "App.py": b"twin\n"})
    with pytest.raises(update.UpdateError, match="capitals"):
        update.plan_update(tmp_path, release, github)
    monkeypatch.setattr(update, "MAX_TOTAL_BYTES", 10)
    with pytest.raises(update.UpdateError, match="larger than expected"):
        update.plan_update(tmp_path, release, FakeGitHub(B).add(B, RELEASE_B))


def test_the_question_names_files_size_and_packages(tmp_path):
    installed(tmp_path, RELEASE_A)
    github = FakeGitHub(B).add(B, {**RELEASE_B, "requirements.txt": b"flask==3.2.0\n"})
    plan = update.plan_update(tmp_path, update.Release("0.11.1", B), github)
    assert update.update_question(plan) == (
        "AlgoGuard stops, 5 program files (1 KB) are updated, and your settings, data and "
        "Python environment are kept. Its Python packages are updated too (a few minutes)."
        "\n\nUpdate to 0.11.1 now?")


def update_to(folder, github, release):
    plan = update.plan_update(folder, release, github)
    staging = update.download(folder, plan, github)
    journal = update.apply_update(folder, plan, staging)
    update.finish_update(folder, plan, journal)
    return plan, journal


def test_an_update_replaces_only_program_files_and_keeps_a_backup(tmp_path):
    installed(tmp_path, RELEASE_A)
    own = {".env": b"KEY=secret\n", "database/algoguard.db": b"db", "venv/marker": b"v",
           "captures/x.pcap": b"p", "test-results/evidence.txt": b"local evidence\n"}
    installed(tmp_path, own)
    github = FakeGitHub(B).add(B, RELEASE_B)
    _, journal = update_to(tmp_path, github, update.Release("0.11.1", B))
    for path in ("app_version.py", "app.py", "templates/new.html"):
        assert (tmp_path / path).read_bytes() == RELEASE_B[path]
    assert (tmp_path / "ALGOGUARD.cmd").read_bytes() == b"@echo off\r\necho new\r\n"
    for path, data in own.items():
        assert (tmp_path / path).read_bytes() == data
    assert (journal.parent / "old" / "app.py").read_bytes() == RELEASE_A["app.py"]
    assert json.loads(journal.read_text())["state"] == "done"
    assert not (journal.parent / "new").exists()
    manifest = json.loads((tmp_path / "backups" / update.MANIFEST).read_text())
    assert manifest["release"] == "0.11.1" and "templates/new.html" in manifest["files"]


def test_a_file_that_does_not_match_its_fingerprint_stops_everything(tmp_path):
    installed(tmp_path, RELEASE_A)
    github = FakeGitHub(B).add(B, RELEASE_B)
    plan = update.plan_update(tmp_path, update.Release("0.11.1", B), github)
    github.blobs[update.git_blob_hash(RELEASE_B["app.py"])] = b"print('tampered')\n"
    with pytest.raises(update.UpdateError, match="did not match GitHub's fingerprint"):
        update.download(tmp_path, plan, github)
    assert not (tmp_path / "backups" / "update-0.11.1" / "new").exists()
    assert (tmp_path / "app.py").read_bytes() == RELEASE_A["app.py"]


def test_a_folder_where_a_new_file_goes_stops_the_update_before_anything_changes(tmp_path):
    installed(tmp_path, RELEASE_A)
    (tmp_path / "templates" / "new.html").mkdir(parents=True)
    github = FakeGitHub(B).add(B, RELEASE_B)
    plan = update.plan_update(tmp_path, update.Release("0.11.1", B), github)
    staging = update.download(tmp_path, plan, github)
    with pytest.raises(update.UpdateError, match="is a folder on this computer"):
        update.apply_update(tmp_path, plan, staging)
    assert (tmp_path / "app.py").read_bytes() == RELEASE_A["app.py"]
    assert not (staging.parent / "journal.json").exists()


def test_a_failed_swap_puts_every_file_back(tmp_path, monkeypatch):
    installed(tmp_path, RELEASE_A)
    github = FakeGitHub(B).add(B, RELEASE_B)
    plan = update.plan_update(tmp_path, update.Release("0.11.1", B), github)
    staging = update.download(tmp_path, plan, github)
    real_replace, moved = update.os.replace, []

    def replace(source, destination):
        if str(source).startswith(str(staging)) and len(moved) == 2:
            raise PermissionError("in use")
        if str(source).startswith(str(staging)):
            moved.append(destination)
        real_replace(source, destination)

    monkeypatch.setattr(update.os, "replace", replace)
    with pytest.raises(update.UpdateError, match="previous version was put back"):
        update.apply_update(tmp_path, plan, staging)
    for path, data in RELEASE_A.items():
        expected = data.replace(b"\n", b"\r\n") if path.endswith(".cmd") else data
        assert (tmp_path / path).read_bytes() == expected
    assert not (tmp_path / "templates" / "new.html").exists()


def test_the_next_window_undoes_an_update_the_computer_stopped_in_the_middle(tmp_path):
    installed(tmp_path, RELEASE_A)
    github = FakeGitHub(B).add(B, RELEASE_B)
    plan = update.plan_update(tmp_path, update.Release("0.11.1", B), github)
    journal = update.apply_update(tmp_path, plan, update.download(tmp_path, plan, github))
    update.mark_packages(journal)  # the power went off while pip ran
    assert (tmp_path / "app.py").read_bytes() == RELEASE_B["app.py"]
    assert update.recover(tmp_path) == (
        "The last update did not finish, so AlgoGuard was put back to 0.11.0. Press Set up to "
        "put its Python packages back as well.")
    assert (tmp_path / "app.py").read_bytes() == RELEASE_A["app.py"]
    assert not (tmp_path / "templates" / "new.html").exists()
    assert update.recover(tmp_path) is None  # once only


def test_a_second_update_removes_what_the_new_release_dropped(tmp_path):
    installed(tmp_path, RELEASE_A)
    update_to(tmp_path, FakeGitHub(B).add(B, RELEASE_B), update.Release("0.11.1", B))
    assert (tmp_path / "docs" / "gone.md").exists()  # the first update had no list to go by
    later = {key: value for key, value in RELEASE_B.items() if key != "templates/new.html"}
    later["app_version.py"] = version_file("0.11.2")
    plan, journal = update_to(tmp_path, FakeGitHub(C).add(C, later), update.Release("0.11.2", C))
    assert plan.removed == ("templates/new.html",)
    assert not (tmp_path / "templates" / "new.html").exists()
    assert (journal.parent / "old" / "templates" / "new.html").exists()
    assert not (tmp_path / "backups" / "update-0.11.1").exists()  # one update's backup is kept


def test_only_one_window_updates_at_a_time_and_a_crashed_lock_expires(tmp_path, monkeypatch):
    update.take_lock(tmp_path)
    with pytest.raises(update.UpdateError, match="Another AlgoGuard window"):
        update.take_lock(tmp_path)
    monkeypatch.setattr(update, "_process_alive", lambda pid: False)
    update.take_lock(tmp_path)  # its window is gone
    monkeypatch.setattr(update, "_process_alive", lambda pid: True)
    lock = tmp_path / "backups" / update.LOCK
    lock.write_text(json.dumps({"pid": 1, "time": 0}))
    update.take_lock(tmp_path)  # older than 30 minutes
    update.release_lock(tmp_path)
    assert not lock.exists()


def test_a_release_needing_a_newer_python_is_found_before_anything_changes(tmp_path):
    staging = tmp_path / "new"
    staging.mkdir()
    (staging / "launcher_core.py").write_text('PYTHON_MINIMUM = "3.14.9"\n')
    assert update.required_python(tmp_path, staging) == "3.14.9"
    assert update.python_ok("3.14.9", "3.14.6") is False
    assert update.python_ok("3.14.6", "3.14.10") is True
    assert update.python_ok("3.15.0", "3.14.10") is False


def git(repo, *args, data=None):
    return subprocess.run(["git", "-C", str(repo), *args], input=data, capture_output=True,
                          check=True).stdout


def github_from_git(repo, main, commits):
    """A fake GitHub that answers from a real repository's own objects and fingerprints."""
    github = FakeGitHub(main)
    for commit in commits:
        entries = []
        for line in git(repo, "ls-tree", "-r", "-l", commit).decode().splitlines():
            meta, path = line.split("\t", 1)
            mode, _, blob, size = meta.split()
            entries.append((path, blob, int(size), mode))
            github.blobs[blob] = git(repo, "cat-file", "blob", blob)
        github.trees[commit] = entries
    return github


def test_end_to_end_against_a_real_repository(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "test@example.invalid")
    git(repo, "config", "user.name", "test")
    git(repo, "config", "core.autocrlf", "false")
    attributes = {".gitattributes": b"*.cmd text eol=crlf\n"}
    for path, data in {**RELEASE_A, **attributes}.items():
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        (repo / path).write_bytes(data)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "a")
    first = git(repo, "rev-parse", "HEAD").decode().strip()
    (repo / "docs" / "gone.md").unlink()
    for path, data in RELEASE_B.items():
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        (repo / path).write_bytes(data)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "b")
    second = git(repo, "rev-parse", "HEAD").decode().strip()
    folder = installed(tmp_path / "AlgoGuard", {**RELEASE_A, **attributes})
    (folder / ".env").write_text("KEY=kept\n")
    github = github_from_git(repo, second, [first, second])
    state = update.update_state(folder, github)
    assert state.kind == "available" and state.release is not None
    update_to(folder, github, state.release)
    for path, data in RELEASE_B.items():
        if not path.startswith(update.SKIPPED):
            expected = data.replace(b"\n", b"\r\n") if path.endswith(".cmd") else data
            assert (folder / path).read_bytes() == expected, path
    assert (folder / ".env").read_text() == "KEY=kept\n"
    assert update.update_state(folder, github).text == "Up to date (0.11.1)"
    assert update.plan_update(folder, state.release, github).changed == ()
