"""Rehearse an update through the real AlgoGuard window against the real GitHub.

    pythonw window_rehearsal.py <folder> <main ZIP folder> <out.json>

<folder> is a copy of GitHub's ZIP of main with the 0.11 window files copied in and its release
lowered, so the window offers main's release. The window opens with check_updates=True (as
ALGOGUARD.cmd opens it); only the answer to "Update to ... now?" is given by this script. The
reopened window is closed after a few seconds. Prints what happened as JSON.
"""
import importlib.machinery
import importlib.util
import json
import sys
import time
from pathlib import Path

folder, reference, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
sys.path.insert(0, str(folder))
loader = importlib.machinery.SourceFileLoader("algoguard_launcher",
                                              str(folder / "algoguard_launcher.pyw"))
spec = importlib.util.spec_from_loader("algoguard_launcher", loader)
module = importlib.util.module_from_spec(spec)
loader.exec_module(module)
updater = module.updater

import tkinter as tk  # noqa: E402

asked, reopened, seen, pressed = [], [], [], []
real_popen = module.subprocess.Popen


def answer_yes(title, text):
    asked.append(text)
    return True


def popen(arguments, **options):
    process = real_popen(arguments, **options)
    reopened.append((arguments, process))
    return process


module.messagebox.askyesno = answer_yes
module.subprocess.Popen = popen
started = time.time()
root = tk.Tk()
said = []
real_say = module.LauncherWindow.say


def say(self, text):
    said.append(text.rstrip())
    real_say(self, text)


module.LauncherWindow.say = say  # the log, kept after the window closes
window = module.LauncherWindow(root, folder, check_updates=True)


def watch():
    text = window.update_status.text
    if not seen or seen[-1][1] != text:
        seen.append((round(time.time() - started, 1), text))
    if window.update_status.kind == "available" and not window.busy and not pressed:
        pressed.append(round(time.time() - started, 1))
        window.update()  # what pressing Update does
    elif time.time() - started > 300:
        root.destroy()
        return
    root.after(300, watch)


root.after(300, watch)
root.mainloop()
finished = round(time.time() - started, 1)
time.sleep(4)  # let the reopened window open
for _, process in reopened:
    alive = process.poll() is None
    process.kill()
    seen.append(("reopened window was running", alive))

skip = (*updater.SKIPPED, "backups/", ".env")
expected = {path.relative_to(reference).as_posix(): path.read_bytes()
            for path in reference.rglob("*") if path.is_file()}
expected = {path: data for path, data in expected.items()
            if not path.startswith(skip) and not updater._marker(path)}
differ = sorted(path for path, data in expected.items()
                if not (folder / path).is_file() or (folder / path).read_bytes() != data)
journal = next((folder / "backups").glob("update-*/journal.json"), None)
out.write_text(json.dumps({
    "update_pressed_at_seconds": pressed,
    "updates_line_over_time": seen,
    "question": asked,
    "log": said,
    "seconds_until_the_window_closed": finished,
    "reopened_with": [arguments for arguments, _ in reopened],
    "release_after": updater.installed_release(folder),
    "files_differing_from_mains_zip": differ,
    "env_kept": (folder / ".env").read_text(encoding="utf-8"),
    "journal": json.loads(journal.read_text(encoding="utf-8")) if journal else None,
    "lock_left": (folder / "backups" / updater.LOCK).exists(),
    "manifest_files": len(json.loads((folder / "backups" / updater.MANIFEST).read_text(
        encoding="utf-8"))["files"]) if (folder / "backups" / updater.MANIFEST).exists() else 0,
}, indent=1, default=str), encoding="utf-8")
