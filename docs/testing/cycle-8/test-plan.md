# AlgoGuard test cycle 8: test plan (release 0.11, updates and CSV paste)

Version 1.1 · 2026-12-08 · Board: Testing Kanban, cards C8-*

Version 1.1 adds the two patch releases of the same day: 0.11.1 (documents only, made to run
TC8-08) and 0.11.2 (the AlgoGuard logo on a shortcut, TC8-10, card C8-SYS-03).

## 1. Purpose

Test release 0.11, which adds two things the Lead Architect asked for on 2026-12-08:

- **Updates from the AlgoGuard window.** Respondents install AlgoGuard from GitHub's Download ZIP
  (59 MB) and, until now, downloaded it again for every release. From 0.11 the window checks
  GitHub when it opens and, when `main` holds a higher release, **Update** downloads only the
  files that changed, checks each against GitHub's own fingerprint, keeps a copy of what it
  replaces, swaps the files in and reopens. Chosen on 2026-12-08: check on open and ask first;
  only changed files; GitHub with fingerprints, no signature.
- **CSV paste in Manual Prediction.** One pasted CSV row (with its header line, or a bare row of
  an `algoguard_*.csv` file or of UNSW-NB15) fills every field of the form. Chosen on 2026-12-08:
  one row fills the form.
- **The AlgoGuard logo on a shortcut (release 0.11.2).** Asked for the same evening ("show the
  AlgoGuard logo in the ALGOGUARD.cmd file"). Windows shows the same icon on every `.cmd` file,
  so the window makes an **AlgoGuard** shortcut with the logo that opens `ALGOGUARD.cmd`. Chosen:
  in the AlgoGuard folder and on the Desktop.

## 2. Scope

**In:** `launcher_update.py` (the release check, which files change, the path rules, download,
swap, undo, recovery after a stop, the lock); the window `algoguard_launcher.pyw` (Updates line,
Update button, reopen, the questions it asks); `ALGOGUARD.cmd` and the slim package naming the new
file; the paste box on Manual Prediction in cloud and local mode, in a real browser; an update
against the real GitHub; every regression lane; the first real update through the window at the
next release; the logo shortcut (`launcher_core.make_shortcuts` and the window).

**Out:** signed releases (the option chosen trusts GitHub and git's fingerprints); updating a git
clone or a slim package (the window says to use git, or to download once); installations of 0.10
or older, which have no Update button and download AlgoGuard once more; pasting more than one
row; the hosted pilot (0.11 changes no cloud table or function).

## 3. Build and environment

- Build: branch `feature/0.11` in its own work folder (`C:\Users\sanmi\AlgoGuard-0.11`), from main
  at e12421a, so PC A's running copy stays on main. Each Test Log row names its commit.
  Release 0.11.1 was committed on main; 0.11.2 on branch `feature/0.11.2`
  (`C:\Users\sanmi\AlgoGuard-0.11.2`), from main at e2d5775.
- Lanes: the offline suite, Ruff, Pyright, the browser-script tests (Node), the integration lane
  on the local Supabase stack (Docker), the browser walk (Microsoft Edge), a clean install.
- The real GitHub: GitHub's Download ZIP of `main` and of release 0.9.0 (e04c530), read-only;
  updates are applied only to folders extracted for the test.

## 4. Test cases

| ID | Card | Test case | Expected | How |
|---|---|---|---|---|
| TC8-01 | C8-UNT-01 | CSV paste | A header line and a row fill every field by name (any order, extra columns ignored); a bare row of `algoguard_*.csv` (with or without its label) or of UNSW-NB15 (45 columns) by its column order; tabs (Excel) and quoted values read; the file's label shown ("Attack (Exploits)"); a row of another length, a header without a needed field and an empty paste fill nothing and say why; only the first of several rows used; the box is never sent with the form and its script carries the page's CSP nonce, in cloud and local mode | `tests/csv_paste.test.cjs` (the page's own code, the real sample files), `tests/test_release_0_11.py` |
| TC8-02 | C8-UNT-01 | The release check | The folder's release read from `app_version.py`; main's commit and the release in that commit's own `app_version.py`; offered only when higher, part by part (0.10 above 0.9); no answer, rate limits, git clones and slim packages shown on the Updates line without asking GitHub where not needed; nothing asked outside AlgoGuard's repository or over plain HTTP | `tests/test_launcher_update.py` |
| TC8-03 | C8-UNT-01 | Which files change, and the path rules | Only files whose git fingerprint differs are planned, `.cmd` files compared as GitHub's ZIP has them (CRLF); `test-results/` and `research/` skipped; packages reinstalled only when a `requirements` file changed; files an earlier update installed and the release dropped are removed; a path outside the folder, odd on Windows, or into the settings, `.algoguard/`, `venv/`, data folders or `backups/` stops the whole update (the folders' `.gitkeep`/`.gitignore` markers are left alone); links, case twins and oversized lists refused; the current commit holds no path the rules refuse; the question names the files, size and packages | `tests/test_launcher_update.py` |
| TC8-04 | C8-INT-01 | Download, swap, undo, recovery, lock | Each file checked against its fingerprint before anything is replaced; the replaced files backed up; the settings, data and environment untouched; a failed swap, a folder in the way or failed packages put everything back; an update the computer stopped in the middle is undone when the window next opens, once; one update's backup kept; one window at a time, a crashed window's lock expires; a release needing a newer Python found first; end to end against a real git repository | `tests/test_launcher_update.py`, `tests/test_release_0_11.py` |
| TC8-05 | C8-SYS-01 | The window and the browser | The Updates line and Update button (enabled only when an update is offered); Update waits while AlgoGuard runs from elsewhere; the buttons stay off while an update runs; closing during an update asks; a whole update through the window reopens it; failed packages put the old version back; in Microsoft Edge at 1366 px and 390 px a pasted row fills every field with its own value under the page's CSP | `tests/test_launcher.py`, `tests/test_release_0_11.py`, window pictures, `tests/integration/test_ui_walk.py` |
| TC8-06 | C8-INT-01 | Against the real GitHub | A folder from the Download ZIP of main plans no change; after two edits exactly those two, and the downloads equal the ZIP's; a folder from release 0.9.0's ZIP is offered main's release and, updated, equals the ZIP of main byte for byte, with its settings and data kept | `test-results/release_0_11/real_github_check.py` |
| TC8-07 | C8-REG-01 | Regression | Offline suite, Ruff, Pyright, Node tests, the integration lane, the browser walk, the clean install, sustained load | The lanes on the branch's last commit; CI after the merge |
| TC8-08 | C8-SYS-02 | The first real update through the window | A folder installed from GitHub's Download ZIP at 0.11.0 shows the next release on its Updates line; Update downloads only the changed files, reopens, and AlgoGuard runs the new release with its settings and approval kept | At the next release, on PC A, with the Lead Architect |
| TC8-10 | C8-SYS-03 | The logo shortcut | The window makes `AlgoGuard.lnk` (target `ALGOGUARD.cmd`, started in the AlgoGuard folder, icon `Algoguard_Logo.ico`) in the folder and on the Desktop the first time it opens and after each Set up that finishes; once only (a deleted Desktop shortcut is not made again); a Desktop shortcut that opens another folder is left alone, and replaced once that folder is deleted; a failure is only reported in the window's log; no folder name can change what PowerShell runs; tests never touch the Desktop. Through a real update from 0.11.1 to 0.11.2 on PC A, the test installation's window makes both shortcuts and the Desktop one opens AlgoGuard | `tests/test_release_0_11_2.py` (real Windows shortcuts in a test folder); the Lead Architect's test installation on PC A |
| TC8-09 | C8-DOC-02 | Completion | Results and what is left | Completion report |

## 5. Entry and exit

- **Entry:** the design chosen by the Lead Architect on 2026-12-08 (check on open and ask; only
  changed files; GitHub with fingerprints; one pasted row fills the form).
- **Exit:** TC8-01 to TC8-07 pass on the branch; TC8-08 run at the next release (or recorded as
  Not run, with the reason); TC8-10 passes with release 0.11.2; the completion report accepted
  by the Lead Architect.

## 6. Records

Test Log: `docs/testing/cycle-8/test-log.md`. New defects, if any: `docs/testing/cycle-8/defects.md`
(from DEF-56) and a DEF card each. Board change logs: `test-results/board_updates_*.json`.
