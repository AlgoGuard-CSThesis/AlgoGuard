"""TC8-08: what an installation keeps across an update, before and after (no contents shown).

    python -I snapshot.py <AlgoGuard folder> <out.json>

Records fingerprints (SHA-256) of the settings file and of every file in `.algoguard/` (the
installation's identity, outbox and leases), the Python environment's file count and newest
change, the release in `app_version.py`, the program files' git fingerprints, and what the
updater left in `backups/`. Values are never printed, only their fingerprints.
"""
import hashlib
import json
import sys
from pathlib import Path

folder, out = Path(sys.argv[1]), Path(sys.argv[2])
sys.path.insert(0, str(folder))
import launcher_update as update  # noqa: E402  (the folder's own updater)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


identity = folder / ".algoguard"
venv = folder / "venv"
venv_files = [p for p in venv.rglob("*") if p.is_file()] if venv.exists() else []
program = {}
for path in sorted(folder.rglob("*")):
    rel = path.relative_to(folder).as_posix()
    if not path.is_file() or rel == ".env" or rel.startswith((*update.PROTECTED,
                                                              *update.SKIPPED)):
        continue
    if "__pycache__" in rel:
        continue
    program[rel] = update.local_blob_hash(path, update.crlf(rel))
backups = folder / "backups"
journal = None
for candidate in sorted(backups.glob("update-*/journal.json")) if backups.exists() else []:
    journal = {"file": candidate.relative_to(folder).as_posix(),
               **json.loads(candidate.read_text(encoding="utf-8"))}
snapshot = {
    "release": update.installed_release(folder),
    "settings_sha256": sha(folder / ".env") if (folder / ".env").exists() else None,
    "identity_files": {p.relative_to(folder).as_posix(): sha(p)
                       for p in sorted(identity.rglob("*")) if p.is_file()}
    if identity.exists() else {},
    "venv": {"files": len(venv_files),
             "newest_change": max((p.stat().st_mtime for p in venv_files), default=None)},
    "program_files": len(program),
    "program_fingerprints": program,
    "backups": sorted(p.relative_to(folder).as_posix() for p in backups.iterdir())
    if backups.exists() else [],
    "journal": journal,
}
out.write_text(json.dumps(snapshot, indent=1), encoding="utf-8")
print(json.dumps({key: value for key, value in snapshot.items()
                  if key not in ("program_fingerprints", "identity_files")}, indent=1))
print("identity files:", len(snapshot["identity_files"]))
