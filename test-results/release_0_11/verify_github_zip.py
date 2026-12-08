"""Check GitHub's Download ZIP of main against a commit: the same files, the same contents
(GitHub's ZIP keeps the repository's line endings; .cmd files get CRLF from .gitattributes),
the commit named in the ZIP, the release, the updater file, and no model, database or .env.

    python -I verify_github_zip.py <AlgoGuard-main.zip> <repository folder> <commit> [release]

The release defaults to 0.11.0 (release_0_10/verify_github_zip.py with the release as an argument).
"""
import hashlib
import json
import subprocess
import sys
import zipfile
from pathlib import Path

archive_path, repo, commit = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
expected_release = sys.argv[4] if len(sys.argv) > 4 else "0.11.0"


def git(*args, binary=False):
    done = subprocess.run(["git", *args], cwd=repo, capture_output=True, check=True)
    return done.stdout if binary else done.stdout.decode("utf-8")


full = git("rev-parse", commit).strip()
tracked = [line.split("\t", 1)[1] for line in git("ls-tree", "-r", full).splitlines()]
with zipfile.ZipFile(archive_path) as archive:
    comment = archive.comment.decode("ascii", "replace").strip()
    names = [name for name in archive.namelist() if not name.endswith("/")]
    prefix = names[0].split("/", 1)[0] + "/"
    files = {name[len(prefix):]: archive.read(name) for name in names}

missing = sorted(set(tracked) - set(files))
extra = sorted(set(files) - set(tracked))
differ, cmd_without_crlf = [], []
for path in sorted(set(tracked) & set(files)):
    blob = git("cat-file", "-p", f"{full}:{path}", binary=True)
    expected = blob
    if path.lower().endswith(".cmd"):
        expected = blob.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        if b"\n" in files[path].replace(b"\r\n", b""):
            cmd_without_crlf.append(path)
    if files[path] != expected:
        differ.append(path)

release = next((line for line in files.get("app_version.py", b"").decode().splitlines()
                if line.startswith("RELEASE")), None)
result = {
    "zip": archive_path.name, "bytes": archive_path.stat().st_size,
    "sha256": hashlib.sha256(archive_path.read_bytes()).hexdigest().upper(),
    "folder": prefix.rstrip("/"), "zip_comment_commit": comment, "commit": full,
    "zip_is_commit": comment == full, "files": len(files), "tracked_files": len(tracked),
    "missing": missing, "extra": extra, "content_differs": differ,
    "cmd_files": sorted(p for p in files if p.lower().endswith(".cmd")),
    "cmd_without_crlf": cmd_without_crlf, "release_line": release,
    "updater_in_zip": "launcher_update.py" in files,
    "models_or_databases": sorted(p for p in files if p.endswith((".joblib", ".db", ".sqlite3"))),
    "env_files": sorted(p for p in files if Path(p).name.startswith(".env")),
}
print(json.dumps(result, indent=2))
ok = (result["zip_is_commit"] and not missing and not extra and not differ
      and not cmd_without_crlf and release == f'RELEASE = "{expected_release}"'
      and result["updater_in_zip"] and not result["models_or_databases"])
print("OK" if ok else "NOT OK")
sys.exit(0 if ok else 1)
