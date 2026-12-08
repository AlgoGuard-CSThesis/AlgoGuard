# AlgoGuard test cycle 8: Defect Reports (2026-12-08 onwards)

Numbering continues from cycle 6 (DEF-55); cycle 7 has found none so far. Each defect also has
a card on the Testing Kanban.

## DEF-56 A window test is skipped at random when a new Tk window fails to start during a test run

| Field | Value |
|---|---|
| Found by | TC8-10, `tests/test_release_0_11_2.py` run alone on 19e38c6 (C8-SYS-03, Victor Alexander A. Ong) |
| Date found | 2026-12-08 |
| Severity / Priority | Low (test only; the AlgoGuard window opens one Tk window per run and is unchanged) / Medium (a skipped test passes silently, so a window test could go unchecked) |
| Build | 19e38c6 (`feature/0.11.2`); the shared fixture `tk_root` in `tests/test_launcher.py` is the same on main, where the skip was first seen (Test Log row 5, 2 of 4 runs of `tests/test_launcher.py`) and put down to PC A's Python without a report |
| Environment | PC A, Python 3.14.6 with its own Tcl/Tk 8.6, pytest in the AlgoGuard venv |
| Status | **Closed** 2026-12-08: release 0.11.2 merged into main as 642d2f4 and pushed; CI run 48058785289 passed on Python 3.14.6 and 3.14.10 (Test Log row 26) |
| Cause | Every window test opens a new Tk window through the fixture `tk_root`, which skips the test when Tk cannot start, as a machine with no display needs. On PC A a new Tk window in a test run now and then fails to read one of Tk's own files ("Can't find a usable tk.tcl ... couldn't read file .../tk8.6/button.tcl: no such file or directory", or the same for `init.tcl`), although the files are there and the run before read them. The fixture took that for "no display" and skipped the test. It is not caused by the new code: a throwaway test that only opened and closed a Tk window, with no AlgoGuard code, failed the same way in 4 of 48 starts in one series (and in none of 120 in another). Why Tcl cannot read the file was not established; collecting the previous window's Tcl interpreter at once did not help (7 of 12 runs still skipped) |
| Fixed in commit | 035f545 (`feature/0.11.2`): `tk_root` tries a new Tk window up to three times and skips only when all three fail, so a machine with no display still skips. AlgoGuard's own code is unchanged |
| Re-test | With a counting copy of the fix (not committed): in 12 runs alone, the first try failed 5 times and the second try worked each time; all 15 tests ran in 12 of 12 runs. The committed fix: 12 of 12 runs with all 15 passed; the window, update and package tests 175 passed; Ruff clean (Test Log row 20). The offline lanes on 035f545: 1,233 passed, 0 failed; Ruff clean; Pyright 0 errors; Node 33 passed (row 21) |

**Expected:** every window test runs and passes on PC A.

**Actual:** run alone, `tests/test_release_0_11_2.py` gave "14 passed, 1 skipped" in 4 of 8
runs: `test_the_window_makes_the_shortcuts_once` skipped with "no display for Tkinter (Can't
find a usable tk.tcl ...)". In the full offline lanes and with the neighbouring launcher tests
all 15 ran and passed (Test Log rows 18 and 19).

## DEF-57 A Desktop AlgoGuard shortcut whose folder was deleted is kept, and the new installation never replaces it

| Field | Value |
|---|---|
| Found by | TC8-10, review of the Desktop rule on 19e38c6 before the merge, in planning the real test on PC A (C8-SYS-03, Victor Alexander A. Ong) |
| Date found | 2026-12-08 |
| Severity / Priority | Low (the Desktop keeps a shortcut that opens nothing; the AlgoGuard folder's own shortcut and `ALGOGUARD.cmd` still work) / High (fixed before the release reaches anyone) |
| Build | 19e38c6 and 035f545 (`feature/0.11.2`); never on main |
| Environment | Windows 11, PC A; any computer where an AlgoGuard folder with a Desktop shortcut is deleted and AlgoGuard is installed again in another folder |
| Status | **Closed** 2026-12-08: release 0.11.2 merged into main as 642d2f4 and pushed; on PC A the test installation, updated to 0.11.2 through its window, made both shortcuts (Test Log row 24); CI run 48058785289 passed on Python 3.14.6 and 3.14.10 (row 26) |
| Cause | The shortcut script leaves a Desktop `AlgoGuard.lnk` that opens another folder as it is, so as not to take the Desktop from a second installation in use. It did not check that the other folder still exists. A deleted installation (on PC A, the test installation of TC8-08 and TC8-10 once the Lead Architect removes it; for a respondent, an old folder after downloading AlgoGuard again) left a Desktop shortcut that opens nothing, and the next installation's window reported "The Desktop already has an AlgoGuard shortcut that opens another AlgoGuard folder, so it was left as it is", wrote its marker and never tried again |
| Fixed in commit | 717ee3e (`feature/0.11.2`): another folder's Desktop shortcut is left alone only while its `ALGOGUARD.cmd` exists, and replaced otherwise. The Analyst and Maintainer Guides say so |
| Re-test | A new test with real Windows shortcuts: an installation makes its shortcuts with a test Desktop, its folder is deleted, a second installation then makes both and the Desktop shortcut opens the second; it failed before the fix (only the folder's shortcut made, the Desktop "left as it is") and passes after it. The existing test still leaves the Desktop shortcut of a folder that exists alone. `tests/test_release_0_11_2.py` 16 passed; Ruff clean (Test Log row 22). The offline lanes on 717ee3e: 1,234 passed, 0 failed; Ruff clean; Pyright 0 errors; Node 33 passed (row 23) |

**Expected:** a Desktop shortcut that opens a deleted AlgoGuard folder is replaced by the new
installation's.

**Actual:** the new installation made only its folder's shortcut and said the Desktop's "opens
another AlgoGuard folder, so it was left as it is"; the Desktop kept a shortcut that opens
nothing.
