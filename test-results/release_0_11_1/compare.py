"""TC8-08: compare the before and after snapshots, and the folder with GitHub's main.

    python -I compare.py <before.json> <after.json> <AlgoGuard folder>
"""
import json
import sys
from pathlib import Path

before = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
after = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
folder = Path(sys.argv[3])
sys.path.insert(0, str(folder))
import launcher_update as update  # noqa: E402

old, new = before["program_fingerprints"], after["program_fingerprints"]
release = update.latest_release()
plan = update.plan_update(folder, release)
result = {
    "release": [before["release"], after["release"]],
    "program_files_changed": sorted(p for p in old.keys() & new.keys() if old[p] != new[p]),
    "program_files_added": sorted(new.keys() - old.keys()),
    "program_files_removed": sorted(old.keys() - new.keys()),
    "settings_kept": before["settings_sha256"] == after["settings_sha256"],
    "identity_files": {p: ("same" if before["identity_files"].get(p) == h else "changed")
                       for p, h in after["identity_files"].items()},
    "identity_files_gone": sorted(before["identity_files"].keys()
                                  - after["identity_files"].keys()),
    "venv_untouched": before["venv"] == after["venv"],
    "github_main": {"release": release.version, "commit": release.commit},
    "files_still_differing_from_github": [item.path for item in plan.changed],
    "files_github_would_remove": list(plan.removed),
    "updates_line_now": update.update_state(folder).text,
}
print(json.dumps(result, indent=1))
