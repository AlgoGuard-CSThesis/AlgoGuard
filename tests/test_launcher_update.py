"""Release 0.11: patch updates in the AlgoGuard window (launcher_update.py), against a fake
GitHub that answers the update's few kinds of request."""
import json
import subprocess
import urllib.parse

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
