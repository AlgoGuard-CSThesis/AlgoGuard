"""AlgoGuard launcher window: set up, enter the settings, start and stop AlgoGuard.

Opened by ALGOGUARD.cmd, with --set-up right after it installed Python. On a first run the window
guides: it offers Set up, then opens Settings, then starts AlgoGuard. When it opens it also asks
GitHub for a newer release and offers Update (launcher_update.py); with --start (after an update)
it starts AlgoGuard once ready. The first time it opens, and after each Set up, it makes the
"AlgoGuard" shortcut with the logo in the folder and on the Desktop (release 0.11.2). Standard
library only; all logic is in launcher_core.py and launcher_update.py.
"""
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import messagebox, scrolledtext, ttk

import launcher_core as core
import launcher_update as updater  # not "update": the window has an update() method

OK, NOT_OK = "#1f9d55", "#c0392b"
# The heading spells the name as the pages do, "Guard" in teal. This teal is a little deeper than
# the pages' one so that it still reads well on the window's light grey.
BRAND_TEAL = "#0c8a7d"
TITLE_FONT = ("Segoe UI", 14, "bold")
# Child output arrives line by line and as UTF-8, whatever the console's code page is.
CHILD_ENV = {**os.environ, "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8"}


def _spawn(command, folder):
    return subprocess.Popen(command, cwd=str(folder), stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                            errors="replace", env=CHILD_ENV, creationflags=core.NO_WINDOW)


class LauncherWindow:
    def __init__(self, root, folder, *, guide=False, set_up_now=False, check_updates=False,
                 start_now=False, shortcuts=False):
        self.root, self.folder = root, Path(folder)
        self.shortcuts = shortcuts  # only the real window touches the Desktop, never a test
        self.process = None
        self.url = None
        self.busy = False
        self.guided = False  # True while a first run goes Set up -> Settings -> Start
        self.updating = False  # from pressing Update until the update ends or is declined
        self.restart_after = False  # AlgoGuard ran when the update began: start it again
        self.update_status = updater.UpdateState("unchecked", "Checked when the window opens")
        self.messages = queue.Queue()
        root.title("AlgoGuard")
        root.resizable(False, False)
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.logo = self._load_logo()  # kept here: Tk stops showing a picture nobody holds
        frame = ttk.Frame(root, padding=14)
        frame.grid()
        heading = ttk.Frame(frame)
        heading.grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))
        if self.logo is not None:
            ttk.Label(heading, image=self.logo).pack(side="left", padx=(0, 8))
        # Two labels with no padding or border, so the name reads as one word.
        tk.Label(heading, text="Algo", font=TITLE_FONT, padx=0, bd=0).pack(side="left")
        tk.Label(heading, text="Guard", font=TITLE_FONT, fg=BRAND_TEAL, padx=0, bd=0).pack(
            side="left")
        self.status_labels = {}
        names = [name for name, _ in core.Status(*[core.Check(False, "")] * 5).rows()]
        for row, name in enumerate(names, start=1):
            ttk.Label(frame, text=name).grid(row=row, column=0, sticky="w", padx=(0, 12))
            label = tk.Label(frame, text="...", anchor="w", justify="left", wraplength=360)
            label.grid(row=row, column=1, columnspan=2, sticky="w")
            self.status_labels[name] = label
        ttk.Label(frame, text="Updates").grid(row=6, column=0, sticky="w", padx=(0, 12))
        self.status_labels["Updates"] = tk.Label(frame, text="...", anchor="w", justify="left",
                                                 wraplength=360)
        self.status_labels["Updates"].grid(row=6, column=1, columnspan=2, sticky="w")
        actions = ttk.Frame(frame)
        actions.grid(row=7, column=0, columnspan=3, sticky="w", pady=(12, 4))
        specs = [("setup", "Set up", self.set_up), ("settings", "Settings...", self.settings),
                 ("start", "Start", self.start), ("stop", "Stop", self.stop),
                 ("open", "Open AlgoGuard", self.open_browser)]
        self.buttons = {}
        for column, (key, text, command) in enumerate(specs):
            self.buttons[key] = tk.Button(actions, text=text, width=14, command=command)
            self.buttons[key].grid(row=0, column=column, padx=(0, 6))
        extra = ttk.Frame(frame)
        extra.grid(row=8, column=0, columnspan=3, sticky="w", pady=(4, 8))
        self.buttons["admin"] = tk.Button(
            extra, text="Restart as administrator (for live capture)", command=self.elevate)
        self.buttons["admin"].grid(row=0, column=0, padx=(0, 6))
        self.buttons["npcap"] = tk.Button(
            extra, text="Install Npcap (for live capture)", command=self.install_npcap)
        self.buttons["npcap"].grid(row=0, column=1)
        self.buttons["update"] = tk.Button(extra, text="Update", command=self.update)
        self.buttons["update"].grid(row=0, column=2, padx=(6, 0))
        self.progress = ttk.Progressbar(frame, mode="indeterminate", length=520)
        self.progress.grid(row=9, column=0, columnspan=3, sticky="we")
        self.progress.grid_remove()  # shown only while Set up works
        self.log = scrolledtext.ScrolledText(frame, width=74, height=12, state="disabled",
                                             font=("Consolas", 9))
        self.log.grid(row=10, column=0, columnspan=3, pady=(8, 0))
        self.refresh()
        root.after(200, self.pump)
        if shortcuts and not core.shortcuts_made(self.folder):
            threading.Thread(target=self._make_shortcuts, daemon=True).start()
        if check_updates:
            self.check_for_updates()
        if start_now:
            root.after(500, self.start_when_ready)
        if guide:
            root.after(300, self.begin_guide, set_up_now)

    # -- display ---------------------------------------------------------------------
    def _load_logo(self):
        """Put the AlgoGuard logo in the title bar and on the taskbar, and return the small one
        for the heading. A missing or damaged file is skipped; the window works without it."""
        icon, picture = self.folder / core.LOGO_ICON, self.folder / core.LOGO_PICTURE
        if icon.is_file():
            try:
                self.root.iconbitmap(default=str(icon))  # this window and the Settings dialog
            except tk.TclError:
                pass
        if not picture.is_file():
            return None
        try:
            return tk.PhotoImage(master=self.root, file=str(picture))
        except tk.TclError:
            return None

    def show_progress(self, working):
        """A moving bar while Set up works, nothing otherwise; a full bar left looks stuck."""
        if working:
            self.progress.grid()
            self.progress.start(12)
        else:
            self.progress.stop()
            self.progress.grid_remove()

    def say(self, text):
        self.log.configure(state="normal")
        self.log.insert("end", text.rstrip() + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def refresh(self):
        state = core.status(self.folder)
        for name, check in state.rows():
            self.status_labels[name].configure(text=check.text, fg=OK if check.ok else NOT_OK)
        self.status_labels["Updates"].configure(text=self.update_status.text,
                                                fg=OK if self.update_status.ok else NOT_OK)
        ours = self.process is not None and self.process.poll() is None
        ready = state.python.ok and state.packages.ok and state.settings.ok
        enabled = {
            "setup": state.python.ok and not self.busy and not ours,
            "settings": not self.busy and not ours,
            "start": ready and not self.busy and not ours and not state.running.ok,
            "stop": ours,
            "open": state.running.ok,
            "admin": not self.busy and not ours,
            "npcap": not state.npcap.ok and not self.busy,
            "update": self.update_status.kind == "available" and not self.busy,
        }
        for key, on in enabled.items():
            self.buttons[key].configure(state="normal" if on else "disabled")
        if state.running.ok and not ours and self.url is None:
            self.url = f"http://127.0.0.1:{core.configured_port(self.folder)}"
        return state

    def pump(self):
        """Apply what the worker threads reported; runs on the window's own thread."""
        try:
            while True:
                kind, value = self.messages.get_nowait()
                if kind == "log":
                    self.say(value)
                elif kind == "ready":
                    self.url = value
                    self.say(core.opening_browser(value, ready=True))
                    webbrowser.open(value)
                    self.refresh()
                elif kind in ("done", "set_up_done"):
                    if not self.updating:  # AlgoGuard stopped for an update: still busy
                        self.busy = False
                        self.show_progress(False)
                    self.refresh()
                    if kind == "set_up_done" and self.guided:
                        if value:
                            self.continue_guide()
                        else:
                            self.guided = False
                elif kind == "npcap_ready":
                    self.run_npcap_installer(value)
                elif kind == "update_state":
                    self.update_status = value
                    self.refresh()
                elif kind == "update_plan":
                    self.offer_update(value)
                elif kind == "update_failed":
                    self.updating = self.busy = False
                    self.show_progress(False)
                    self.say(value)
                    self.refresh()
                elif kind == "updated":
                    self.say(f"Updated to {value}. The window reopens.")
                    if self.reopen():
                        return  # this window is closing; nothing more to pump
        except queue.Empty:
            pass
        self.root.after(200, self.pump)

    # -- first run ---------------------------------------------------------------------
    def begin_guide(self, set_up_now=False):
        """When the window opens: offer what is missing. Daily use (all ready) is untouched."""
        step = core.next_step(self.refresh())
        if step == "set_up" and (set_up_now or messagebox.askyesno("AlgoGuard",
                                                                   core.SET_UP_QUESTION)):
            self.guided = True
            self.set_up()
        elif step == "settings":
            self.guided = True
            self.settings()

    def continue_guide(self):
        """After a guided Set up or Settings: go on to the next missing step."""
        state = self.refresh()
        step = core.next_step(state)
        if not state.npcap.ok and step in ("settings", "start"):
            self.say(core.NPCAP_HINT)
        if step == "settings":
            self.settings()
            return
        self.guided = False
        if step == "start":
            self.start()

    # -- actions ---------------------------------------------------------------------
    def set_up(self):
        self.busy = True
        self.show_progress(True)
        self.refresh()
        threading.Thread(target=self._run_setup, daemon=True).start()

    def _run_setup(self):
        finished = False
        try:
            for step in core.setup_steps(self.folder):
                self.messages.put(("log", step.label + "..."))
                process = _spawn(step.command, self.folder)
                for line in process.stdout:
                    self.messages.put(("log", line))
                if process.wait() != 0:
                    self.messages.put(("log", "Setup did not finish. Check the internet "
                                              "connection and press Set up again."))
                    return
            finished = True
            self.messages.put(("log", "Setup finished." if self.guided else
                               "Setup finished. Enter the settings, then press Start."))
            if self.shortcuts:
                self._make_shortcuts()
        except OSError as error:
            self.messages.put(("log", f"Setup could not run: {error}"))
        finally:
            self.messages.put(("set_up_done", finished))

    def _make_shortcuts(self):
        """On a worker thread: the logo shortcut in the folder and on the Desktop."""
        self.messages.put(("log", core.make_shortcuts(self.folder)))

    def settings(self):
        url, has_key = core.read_settings(self.folder)
        dialog = tk.Toplevel(self.root)
        dialog.title("AlgoGuard settings")
        dialog.resizable(False, False)
        dialog.transient(self.root)
        body = ttk.Frame(dialog, padding=14)
        body.grid()
        ttk.Label(body, text="Enter the two values your administrator gave you.").grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
        ttk.Label(body, text="Project URL").grid(row=1, column=0, sticky="w")
        url_box = ttk.Entry(body, width=58)
        url_box.insert(0, url)
        url_box.grid(row=1, column=1, pady=2)
        ttk.Label(body, text="Publishable key").grid(row=2, column=0, sticky="w")
        key_box = ttk.Entry(body, width=58)
        key_box.grid(row=2, column=1, pady=2)
        ttk.Label(body, text="A key is saved. Leave the box empty to keep it." if has_key
                  else "No key saved yet. It starts with sb_publishable_.").grid(
            row=3, column=1, sticky="w")
        result = tk.Label(body, text="", anchor="w", justify="left", wraplength=420)
        result.grid(row=4, column=0, columnspan=2, sticky="w", pady=(8, 0))

        def close():
            self.guided = False  # closing the form without saving ends a first run here
            dialog.destroy()

        def save():
            key = key_box.get().strip()
            if not key and has_key and url_box.get().strip() == url:
                close()
                return
            if not key:
                result.configure(text="Enter the publishable key as well.", fg=NOT_OK)
                return
            try:
                core.write_settings(self.folder, url_box.get(), key)
            except (core.SettingsError, OSError) as error:
                result.configure(text=str(error), fg=NOT_OK)
                return
            code, message = core.check_settings(self.folder)
            result.configure(text="Saved. " + message, fg=OK if code in (0, None) else NOT_OK)
            self.say("Settings saved. " + message)
            self.refresh()
            if code == 0 and self.guided:
                dialog.destroy()
                self.continue_guide()

        buttons = ttk.Frame(body)
        buttons.grid(row=5, column=0, columnspan=2, sticky="e", pady=(10, 0))
        ttk.Button(buttons, text="Save", command=save).grid(row=0, column=0, padx=(0, 6))
        ttk.Button(buttons, text="Close", command=close).grid(row=0, column=1)
        dialog.protocol("WM_DELETE_WINDOW", close)
        url_box.focus_set()

    def start(self):
        try:
            self.process = _spawn(core.start_command(self.folder), self.folder)
        except OSError as error:
            self.say(f"AlgoGuard could not start: {error}")
            return
        self.url = None
        self.say("Starting AlgoGuard...")
        threading.Thread(target=self._follow, args=(self.process,), daemon=True).start()
        self.refresh()

    def _follow(self, process):
        announced = False
        for line in process.stdout:
            self.messages.put(("log", line))
            url = core.running_url(line)
            if url and not announced:
                announced = True
                self.messages.put(("ready", url))
        process.wait()
        self.messages.put(("log", "AlgoGuard has stopped."))
        self.messages.put(("done", None))

    def stop(self):
        if self.process is not None and self.process.poll() is None:
            subprocess.run(["taskkill", "/PID", str(self.process.pid), "/T", "/F"],
                           capture_output=True, creationflags=core.NO_WINDOW)
        self.url = None
        self.root.after(600, self.refresh)

    def open_browser(self):
        url = self.url or f"http://127.0.0.1:{core.configured_port(self.folder)}"
        self.say(core.opening_browser(url))
        webbrowser.open(url)

    def elevate(self):
        script = str(Path(__file__).resolve())
        if core.run_as_administrator(sys.executable, f'"{script}"', self.folder):
            self.root.destroy()
        else:
            self.say("Windows did not start AlgoGuard as administrator.")

    def install_npcap(self):
        self.busy = True
        self.show_progress(True)
        self.refresh()
        self.say(f"Downloading Npcap {core.NPCAP_VERSION} from npcap.com...")
        threading.Thread(target=self._get_npcap, daemon=True).start()

    def _get_npcap(self):
        try:
            self.messages.put(("npcap_ready", str(core.download_npcap())))
        except core.DownloadError as error:
            self.messages.put(("log", str(error)))
        finally:
            self.messages.put(("done", None))

    def run_npcap_installer(self, path):
        """The download matched its fingerprint; Npcap's own installer does the rest."""
        if core.run_as_administrator(path):
            self.say("Npcap's installer is open. Keep its default options and follow its steps; "
                     "the Npcap line turns green when it is done.")
            self.root.after(3000, self.watch_npcap, time.monotonic() + 1800)
        else:
            self.say("Windows did not start Npcap's installer. Press Install Npcap to try again.")

    def watch_npcap(self, deadline):
        if core.npcap_found():
            self.refresh()
            self.say("Npcap is installed. If AlgoGuard is running, press Stop, then Start, to "
                     "use live capture.")
        elif time.monotonic() < deadline:
            self.root.after(3000, self.watch_npcap, deadline)

    # -- updates (release 0.11) --------------------------------------------------------
    def check_for_updates(self):
        """When the window opens: undo a half-done update, then ask GitHub in the background."""
        try:
            message = updater.recover(self.folder)
        except (OSError, ValueError, updater.UpdateError) as error:
            message = f"An unfinished update could not be undone ({error})."
        if message:
            self.say(message)
        self.update_status = updater.UpdateState("unchecked", "Checking GitHub...")
        self.refresh()
        threading.Thread(target=self._check, daemon=True).start()

    def _check(self):
        try:
            state = updater.update_state(self.folder)
        except (OSError, ValueError) as error:  # update_state reports its own; this is a guard
            state = updater.UpdateState("unchecked", f"Not checked: {error}")
        self.messages.put(("update_state", state))

    def start_when_ready(self):
        state = self.refresh()
        if state.python.ok and state.packages.ok and state.settings.ok and not state.running.ok:
            self.start()

    def update(self):
        state = self.refresh()
        ours = self.process is not None and self.process.poll() is None
        if state.running.ok and not ours:
            self.say("Close AlgoGuard first, then press Update.")
            return
        release = self.update_status.release
        if release is None:
            return
        self.updating = self.busy = True
        self.show_progress(True)
        self.refresh()
        self.say("Checking which files changed...")
        threading.Thread(target=self._plan_update, args=(release,), daemon=True).start()

    def _plan_update(self, release):
        try:
            self.messages.put(("update_plan", updater.plan_update(self.folder, release)))
        except updater.UpdateError as error:
            self.messages.put(("update_failed", str(error)))

    def offer_update(self, plan):
        if not plan.changed and not plan.removed:
            self.messages.put(("update_failed", "Every file already matches "
                                                f"{plan.release.version}; nothing to download."))
            return
        if not messagebox.askyesno("AlgoGuard", updater.update_question(plan)):
            self.messages.put(("update_failed", "Nothing was changed."))
            return
        self.restart_after = self.process is not None and self.process.poll() is None
        if self.restart_after:
            self.stop()
            assert self.process is not None
            try:
                self.process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.messages.put(("update_failed", "AlgoGuard did not stop, so nothing was "
                                                    "changed. Press Stop, then Update."))
                return
        threading.Thread(target=self._run_update, args=(plan,), daemon=True).start()

    def _pip(self):
        process = _spawn(core.setup_steps(self.folder)[-1].command, self.folder)
        for line in process.stdout:
            self.messages.put(("log", line))
        return process.wait() == 0

    def _run_update(self, plan):
        """On a worker thread. The lock is released before the outcome is reported, so a window
        that reopens at once never meets its own lock."""
        try:
            updater.take_lock(self.folder)
        except updater.UpdateError as error:
            self.messages.put(("update_failed", str(error)))
            return
        try:
            outcome = self._update_files(plan)
        finally:
            updater.release_lock(self.folder)
        self.messages.put(outcome)

    def _update_files(self, plan):
        journal = None
        try:
            self.messages.put(("log", f"Downloading {len(plan.changed)} files from GitHub..."))
            staging = updater.download(self.folder, plan)
            minimum = updater.required_python(self.folder, staging)
            if minimum and not updater.python_ok(minimum):
                shutil.rmtree(staging, ignore_errors=True)
                raise updater.UpdateError(f"This update needs Python {minimum} or later. "
                                          "Download AlgoGuard from GitHub once; nothing was "
                                          "changed.")
            self.messages.put(("log", "Installing the new files..."))
            journal = updater.apply_update(self.folder, plan, staging)
            if plan.packages:
                updater.mark_packages(journal)
                self.messages.put(("log", "Updating AlgoGuard's Python packages (a few "
                                          "minutes)..."))
                if not self._pip():
                    updater.roll_back(self.folder, journal)
                    self.messages.put(("log", "Putting the previous packages back..."))
                    self._pip()
                    raise updater.UpdateError("The packages could not be updated, so the "
                                              "previous version was put back. Check the "
                                              "internet connection and press Update again.")
            updater.finish_update(self.folder, plan, journal)
            return ("updated", plan.release.version)
        except updater.UpdateError as error:
            return ("update_failed", str(error))
        except (OSError, ValueError) as error:
            if journal is not None:
                try:
                    updater.roll_back(self.folder, journal)
                except (OSError, ValueError, updater.UpdateError):
                    pass  # the next window's recover() tries again
            return ("update_failed", f"The update stopped ({error}); the previous version was "
                                     "kept.")

    def reopen(self):
        """Open a fresh window on the updated files, then close this one; False if Windows
        would not open it (this window then stays, usable)."""
        arguments = [sys.executable, str(Path(__file__).resolve())]
        if self.restart_after:
            arguments.append("--start")
        try:
            subprocess.Popen(arguments, cwd=str(self.folder))
        except OSError as error:
            self.updating = self.busy = False
            self.show_progress(False)
            self.say(f"Updated. Close this window and open ALGOGUARD.cmd again ({error}).")
            self.refresh()
            return False
        self.root.destroy()
        return True

    def close(self):
        if self.updating and not messagebox.askyesno(
                "AlgoGuard", "An update is running. If you close this window now, the update is "
                             "undone the next time it opens.\n\nClose anyway?"):
            return
        if self.process is not None and self.process.poll() is None:
            if not messagebox.askyesno(
                    "AlgoGuard", "AlgoGuard is running. Closing this window stops it.\n"
                    "Records waiting to upload are kept.\n\nStop AlgoGuard and close?"):
                return
            self.stop()
        self.root.destroy()


def main():
    core.own_taskbar_button()  # before the first window, so the taskbar shows the logo
    root = tk.Tk()
    LauncherWindow(root, Path(__file__).resolve().parent, guide=True,
                   set_up_now="--set-up" in sys.argv[1:], check_updates=True,
                   start_now="--start" in sys.argv[1:], shortcuts=True)
    root.mainloop()


if __name__ == "__main__":
    main()
