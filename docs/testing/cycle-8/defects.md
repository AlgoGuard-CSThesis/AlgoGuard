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
| Status | Fixed on the branch (035f545); closed when CI passes on main after the merge |
| Cause | Every window test opens a new Tk window through the fixture `tk_root`, which skips the test when Tk cannot start, as a machine with no display needs. On PC A a new Tk window in a test run now and then fails to read one of Tk's own files ("Can't find a usable tk.tcl ... couldn't read file .../tk8.6/button.tcl: no such file or directory", or the same for `init.tcl`), although the files are there and the run before read them. The fixture took that for "no display" and skipped the test. It is not caused by the new code: a throwaway test that only opened and closed a Tk window, with no AlgoGuard code, failed the same way in 4 of 48 starts in one series (and in none of 120 in another). Why Tcl cannot read the file was not established; collecting the previous window's Tcl interpreter at once did not help (7 of 12 runs still skipped) |
| Fixed in commit | 035f545 (`feature/0.11.2`): `tk_root` tries a new Tk window up to three times and skips only when all three fail, so a machine with no display still skips. AlgoGuard's own code is unchanged |
| Re-test | With a counting copy of the fix (not committed): in 12 runs alone, the first try failed 5 times and the second try worked each time; all 15 tests ran in 12 of 12 runs. The committed fix: 12 of 12 runs with all 15 passed; the window, update and package tests 175 passed; Ruff clean (Test Log row 20). The offline lanes on 035f545: 1,233 passed, 0 failed; Ruff clean; Pyright 0 errors; Node 33 passed (row 21) |

**Expected:** every window test runs and passes on PC A.

**Actual:** run alone, `tests/test_release_0_11_2.py` gave "14 passed, 1 skipped" in 4 of 8
runs: `test_the_window_makes_the_shortcuts_once` skipped with "no display for Tkinter (Can't
find a usable tk.tcl ...)". In the full offline lanes and with the neighbouring launcher tests
all 15 ran and passed (Test Log rows 18 and 19).
