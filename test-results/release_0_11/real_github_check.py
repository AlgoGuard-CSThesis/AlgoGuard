"""Release 0.11, against the real GitHub (reads only; writes only under <work folder>).

1. A folder extracted from GitHub's own Download ZIP of main plans no change: launcher_update's
   fingerprints and .cmd line endings agree with GitHub's ZIP for every program file.
2. After two of its files are changed, exactly those two are planned, and the downloaded copies
   equal the ZIP's (the .cmd with CRLF). Nothing in the folder is replaced.
3. A folder extracted from the ZIP of an older release is offered main's release and updated to
   it (everything but pip): afterwards every program file equals the ZIP of main byte for byte,
   and its settings, data and test records are as they were.

    python -I real_github_check.py <launcher_update.py folder> <main.zip> <older.zip> <work folder>
"""
import importlib.util
import json
import shutil
import sys
import zipfile
from pathlib import Path

source, main_zip, old_zip, work = (Path(arg) for arg in sys.argv[1:5])
spec = importlib.util.spec_from_file_location("launcher_update", source / "launcher_update.py")
assert spec and spec.loader
update = importlib.util.module_from_spec(spec)
sys.modules["launcher_update"] = update  # dataclasses look their module up there
spec.loader.exec_module(update)


def extract(archive_path, name):
    target = work / name
    shutil.rmtree(target, ignore_errors=True)
    with zipfile.ZipFile(archive_path) as archive:
        archive.extractall(target)
        comment = archive.comment.decode("ascii", "replace").strip()
    [top] = list(target.iterdir())
    return top, comment


def program_files(folder):
    return {path.relative_to(folder).as_posix(): path.read_bytes()
            for path in folder.rglob("*") if path.is_file()}


release = update.latest_release()
main_folder, main_comment = extract(main_zip, "main")
untouched = update.plan_update(main_folder, release)

originals = {path: (main_folder / path).read_bytes() for path in ("README.md", "ALGOGUARD.cmd")}
for path in originals:
    (main_folder / path).write_bytes(b"changed\r\n")
edited = update.plan_update(main_folder, release)
staging = update.download(main_folder, edited)
downloads_equal = {path: (staging / path).read_bytes() == data for path, data in originals.items()}
still_edited = {path: (main_folder / path).read_bytes() == b"changed\r\n" for path in originals}
for path, data in originals.items():
    (main_folder / path).write_bytes(data)
shutil.rmtree(main_folder / "backups", ignore_errors=True)

old_folder, old_comment = extract(old_zip, "older")
own = {".env": b"NEXT_PUBLIC_SUPABASE_URL=https://example.invalid\n",
       ".algoguard/node.json": b"{}", "database/algoguard.db": b"db", "venv/marker": b"v",
       "test-results/local.txt": b"local\n"}
for path, data in own.items():
    (old_folder / path).parent.mkdir(parents=True, exist_ok=True)
    (old_folder / path).write_bytes(data)
before = update.installed_release(old_folder)
state = update.update_state(old_folder)
plan = update.plan_update(old_folder, release)
journal = update.apply_update(old_folder, plan, update.download(old_folder, plan))
update.finish_update(old_folder, plan, journal)

expected = {path: data for path, data in program_files(main_folder).items()
            if not path.startswith(update.SKIPPED) and not update._marker(path)}
after = program_files(old_folder)
differ = sorted(path for path, data in expected.items() if after.get(path) != data)
left_over = sorted(path for path in after if path not in expected
                   and not path.startswith((*update.SKIPPED, "backups/", *own))
                   and not update._marker(path))
print(json.dumps({
    "main": {"release": release.version, "commit": release.commit,
             "zip_comment": main_comment},
    "1_main_zip_plans_no_change": [item.path for item in untouched.changed],
    "1_files_in_list": len(untouched.tracked),
    "2_planned_after_two_edits": [item.path for item in edited.changed],
    "2_downloads_equal_the_zip": downloads_equal,
    "2_folder_left_as_edited_until_restored": still_edited,
    "3_older": {"zip_comment": old_comment, "release_before": before,
                "updates_row": state.text},
    "3_plan": {"changed": len(plan.changed), "download_bytes": plan.download_bytes,
               "removed": list(plan.removed), "packages": plan.packages,
               "question": update.update_question(plan)},
    "3_release_after": update.installed_release(old_folder),
    "3_program_files_differing_from_main_zip": differ,
    "3_left_over_from_the_older_release_(no_manifest_yet)": left_over,
    "3_own_files_kept": all((old_folder / path).read_bytes() == data
                            for path, data in own.items()),
    "3_state_after": update.update_state(old_folder).text,
    "3_plan_after": [item.path for item in update.plan_update(old_folder, release).changed],
}, indent=1))
