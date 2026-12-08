"""Release 0.11.2: the AlgoGuard logo on a shortcut. Windows gives every .cmd file the same icon,
so Set up, and the window once when it first opens, make an "AlgoGuard" shortcut with the logo in
the AlgoGuard folder and on the Desktop (launcher_core.make_shortcuts)."""
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest

import launcher_core as core
from tests.test_launcher import _window_module, tk_root  # noqa: F401  (fixture)

ROOT = Path(__file__).resolve().parents[1]


class Run:
    """A stand-in for subprocess.run that records the call and answers with fixed output."""

    def __init__(self, stdout="", *, error=None):
        self.stdout, self.error, self.calls = stdout, error, []

    def __call__(self, command, **options):
        self.calls.append((command, options))
        if self.error:
            raise self.error
        return subprocess.CompletedProcess(command, 0, self.stdout, "")


def _installation(folder):
    (folder / "static").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / core.LOGO_ICON, folder / core.LOGO_ICON)
    (folder / "ALGOGUARD.cmd").write_bytes(b"@echo off\r\n")
    return folder


def test_powershell_gets_the_paths_through_its_environment(tmp_path):
    folder = _installation(tmp_path / "Algo Guard's folder")
    run = Run(f"made|{folder / core.SHORTCUT_NAME}\nmade|C:\\Desk\\{core.SHORTCUT_NAME}\n")
    core.make_shortcuts(folder, run=run)
    [(command, options)] = run.calls
    assert command[0].lower().endswith("powershell.exe")
    assert "-NoProfile" in command and "-NonInteractive" in command
    assert command[-1] == core.SHORTCUT_SCRIPT  # fixed text: no path is pasted into it
    env = options["env"]
    assert env["AG_TARGET"] == str(folder / "ALGOGUARD.cmd")
    assert env["AG_FOLDER"] == str(folder)
    assert env["AG_ICON"] == str(folder / core.LOGO_ICON)
    assert "AG_DESKTOP" not in env  # Windows' own Desktop, wherever it is
    assert options["creationflags"] == core.NO_WINDOW and options["timeout"] > 0


@pytest.mark.parametrize("stdout, said, marked", [
    ("made|A\nmade|B\n", "Added AlgoGuard shortcuts with the logo: in this folder and on the "
                         "Desktop.", True),
    ("made|A\ntaken|B\n", "The Desktop already has an AlgoGuard shortcut that opens another "
                          "AlgoGuard folder, so it was left as it is.", True),
    ("made|A\nfailed|D|Access is denied.\n", "The Desktop shortcut could not be made "
                                             "(Access is denied.)", True),
    ("failed|F|Access is denied.\nfailed|D|Access is denied.\n",
     "The AlgoGuard shortcuts could not be made (Access is denied.)", False),
    ("", "The AlgoGuard shortcuts could not be made", False),
])
def test_what_the_window_says_and_whether_it_tries_again(tmp_path, stdout, said, marked):
    folder = _installation(tmp_path)
    text = core.make_shortcuts(folder, run=Run(stdout))
    assert said in text
    assert core.shortcuts_made(folder) is marked


@pytest.mark.parametrize("error", [OSError("powershell.exe not found"),
                                   subprocess.TimeoutExpired("powershell.exe", 60)])
def test_a_shortcut_that_cannot_be_made_never_stops_the_window(tmp_path, error):
    folder = _installation(tmp_path)
    text = core.make_shortcuts(folder, run=Run(error=error))
    assert text.startswith("The AlgoGuard shortcuts could not be made")
    assert "ALGOGUARD.cmd" in text and not core.shortcuts_made(folder)


def test_without_the_logo_file_no_shortcut_is_made(tmp_path):
    folder = _installation(tmp_path)
    (folder / core.LOGO_ICON).unlink()
    run = Run()
    assert "could not be made" in core.make_shortcuts(folder, run=run)
    assert run.calls == [] and not core.shortcuts_made(folder)


def test_the_shortcut_and_its_marker_stay_out_of_git():
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert f"/{core.SHORTCUT_NAME}" in ignored and f"/{core.SHORTCUTS_MARKER}" in ignored


def _read_link(path):
    script = ("$l = (New-Object -ComObject WScript.Shell).CreateShortcut($env:AG_LINK); "
              "$l.TargetPath; $l.WorkingDirectory; $l.IconLocation")
    done = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, text=True, timeout=60,
                          env={**core.os.environ, "AG_LINK": str(path)})
    return done.stdout.splitlines()


@pytest.mark.skipif(sys.platform != "win32" or not shutil.which("powershell.exe"),
                    reason="Windows shortcuts")
def test_real_shortcuts_open_algoguard_with_the_logo(tmp_path):
    folder = _installation(tmp_path / "AlgoGuard-main")
    desktop = tmp_path / "Desktop"
    desktop.mkdir()
    text = core.make_shortcuts(folder, desktop=desktop)
    assert "in this folder and on the Desktop" in text
    for link in (folder / core.SHORTCUT_NAME, desktop / core.SHORTCUT_NAME):
        target, working, icon = _read_link(link)
        assert Path(target) == folder / "ALGOGUARD.cmd"
        assert Path(working) == folder
        assert icon.lower() == f"{folder / core.LOGO_ICON},0".lower()

    other = _installation(tmp_path / "Another AlgoGuard")
    text = core.make_shortcuts(other, desktop=desktop)
    assert "opens another AlgoGuard folder" in text
    assert Path(_read_link(desktop / core.SHORTCUT_NAME)[0]) == folder / "ALGOGUARD.cmd"
    assert Path(_read_link(other / core.SHORTCUT_NAME)[0]) == other / "ALGOGUARD.cmd"


@pytest.mark.skipif(sys.platform != "win32" or not shutil.which("powershell.exe"),
                    reason="Windows shortcuts")
def test_a_desktop_shortcut_to_a_deleted_folder_is_replaced(tmp_path):
    old = _installation(tmp_path / "Old AlgoGuard")
    desktop = tmp_path / "Desktop"
    desktop.mkdir()
    core.make_shortcuts(old, desktop=desktop)
    shutil.rmtree(old)  # the old installation deleted, its Desktop shortcut left behind

    new = _installation(tmp_path / "New AlgoGuard")
    text = core.make_shortcuts(new, desktop=desktop)
    assert "in this folder and on the Desktop" in text
    assert Path(_read_link(desktop / core.SHORTCUT_NAME)[0]) == new / "ALGOGUARD.cmd"


# -- the window ---------------------------------------------------------------------------------
class Immediately:
    """threading.Thread that runs its target at once, so a test sees the result."""

    def __init__(self, target, args=(), daemon=None):
        self.target, self.args = target, args

    def start(self):
        self.target(*self.args)


@pytest.fixture()
def window_parts(tmp_path, monkeypatch, tk_root):  # noqa: F811
    module = _window_module()
    monkeypatch.setattr(core, "port_in_use", lambda port: False)
    monkeypatch.setattr(module.threading, "Thread", Immediately)
    made = []

    def fake_make(folder, **options):
        made.append(Path(folder))
        Path(folder, core.SHORTCUTS_MARKER).write_text("made\n", encoding="utf-8")
        return "Added AlgoGuard shortcuts with the logo: in this folder and on the Desktop."

    monkeypatch.setattr(core, "make_shortcuts", fake_make)
    return module, tk_root, tmp_path, made


def test_a_window_opened_in_a_test_makes_no_shortcut(window_parts):
    module, root, folder, made = window_parts
    module.LauncherWindow(root, folder)
    assert made == []


def test_the_window_makes_the_shortcuts_once(window_parts):
    module, root, folder, made = window_parts
    opened = module.LauncherWindow(root, folder, shortcuts=True)
    assert made == [folder]
    opened.pump()
    assert "Added AlgoGuard shortcuts with the logo" in opened.log.get("1.0", "end")
    module.LauncherWindow(root, folder, shortcuts=True)  # opened again: the marker is there
    assert made == [folder]


def test_set_up_makes_them_again(window_parts, monkeypatch):
    module, root, folder, made = window_parts
    (folder / core.SHORTCUTS_MARKER).write_text("made\n", encoding="utf-8")
    opened = module.LauncherWindow(root, folder, shortcuts=True)
    assert made == []

    class Finished:
        stdout = iter(["Successfully installed\n"])

        def __init__(self, code):
            self.code = code

        def wait(self):
            return self.code

    monkeypatch.setattr(core, "setup_steps", lambda folder: [core.Step("Installing", ["pip"])])
    monkeypatch.setattr(module, "_spawn", lambda command, folder: Finished(1))
    opened._run_setup()
    assert made == []  # a Set up that failed makes nothing
    monkeypatch.setattr(module, "_spawn", lambda command, folder: Finished(0))
    opened._run_setup()
    assert made == [folder]


def test_main_opens_the_window_with_shortcuts(monkeypatch):
    module = _window_module()
    seen = {}
    monkeypatch.setattr(module, "LauncherWindow",
                        lambda root, folder, **options: seen.update(options))
    monkeypatch.setattr(module.tk, "Tk", lambda: types.SimpleNamespace(mainloop=lambda: None))
    monkeypatch.setattr(core, "own_taskbar_button", lambda: True)
    module.main()
    assert seen["shortcuts"] is True
