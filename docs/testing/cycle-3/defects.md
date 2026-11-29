# AlgoGuard test cycle 3: Defect Reports (2026-11-27 onwards)

Numbering continues from cycle 2 (DEF-20 to DEF-33). Each defect also has a card on the Testing
Kanban. DEF-36 came from the evaluation of release 0.6.1, not from a cycle 3 test case: it was
fixed on main and merged into 0.7. DEF-37 was found by CI after 0.7 went onto main. DEF-38 was
found by DEF-36's install check on a family member's computer.

## DEF-34 New Type column makes the Live Monitor feed and the Alerts table too wide at 1366 px

| Field | Value |
|---|---|
| Found by | TC3-22 (C3-USE-01, Brynt M. Timtiman) |
| Date found | 2026-11-27 |
| Severity / Priority | Medium / High |
| Build | cb125d9 (feature/attack-types, release 0.7.0) |
| Environment | PC A, Windows 11, Microsoft Edge (Playwright 1.65.2), 1366 px; local Supabase stack with the 0.7 migration; the 0.7 bundle published locally |
| Status | Closed |
| Fixed in commit | d77f4d3: the type and the guide sit under the attack score (no extra column); the Alerts filter has its own desktop grid |
| Re-test | 2026-11-27 10:17 (d77f4d3) and 10:35 (863dce9): Pass. The feed shows Actual again, the type reads in full, the filter reads "All types". A baseline walk on 0.6.1 (498d7f0) shows the same sideways scroll for the Alerts table's last columns with the walk's very long test computer names, so that part is older than 0.7 (Test Log rows 26 and 30) |

**Steps:** `set RUN_UI_WALK=1`, `UI_WALK_PYTHON` to a Playwright environment and
`CLEAN_INSTALL_MODEL` to the 0.7 bundle; run `pytest -m integration tests/integration/test_ui_walk.py`;
open `desktop-analyst-alerts.jpg` and `desktop-analyst-monitor-csv-running.jpg`.

**Expected:** every column of the feed and the Alerts table readable at 1366 px without sideways
scrolling, as in 0.6.1.

**Actual:** the added Type column makes both tables wider than their panels. The type is cut off
("Reconna", "Expl"), and the Actual and Saved columns (feed) and Status, Review and Description
(Alerts, with the Acknowledge and Resolve buttons) are only reachable by scrolling the table
sideways. The Type filter shows "All typ". The walk's own check passed because the tables scroll
inside their panels and the page itself stays 1366 px wide.

## DEF-35 The response guide says "with the command below" when no command is shown

| Field | Value |
|---|---|
| Found by | TC3-15 (C3-SYS-02, John Brian A. Tiopes) |
| Date found | 2026-11-27 |
| Severity / Priority | Low / Medium |
| Build | cb125d9 |
| Environment | as DEF-34 |
| Status | Closed |
| Fixed in commit | 4156584: the first step mentions the command only when the guide shows one |
| Re-test | 2026-11-27 10:43 (863dce9): Pass; the report's guides read "Block the outside address on your router or firewall." (Test Log row 27) |

**Steps:** create a report from two alerts; open it; read "What to do" (also on Manual Prediction
for an Attack, and on any alert whose outside address is unknown).

**Expected:** the first step offers the command only when the guide shows one.

**Actual:** every level 1 and 2 guide starts "Block the outside address on your router or
firewall, or on this PC with the command below.", but reports never show a command, and neither
do manual entries or flows without a single public address.

## DEF-36 Respondents cannot get a Python that AlgoGuard accepts: it needs exactly 3.14.6, and python.org now points to 3.14.10

| Field | Value |
|---|---|
| Found by | A respondent during the evaluation of 0.6.1, reported by the Lead Architect (area of C3-USE-01, Brynt M. Timtiman) |
| Date found | 2026-11-27 |
| Severity / Priority | High / High |
| Build | 0.6.1+498d7f0, the analyst package of the evaluation (main eb5cf0f has the same code) |
| Environment | A respondent's Windows computer (details not reported). Reproduced on PC A with Python 3.14.10 from python.org's NuGet package in a scratch folder, so PC A's own Python was not changed |
| Status | Closed |
| Fixed in commit | ed28879 on main: AlgoGuard accepts Python 3.14.6 or any later 3.14 release; `ALGOGUARD.cmd` installs Python 3.14.10 when there is no 3.14, and downloads, checks and opens the same installer when only an older 3.14 is there. Checks in e1d2e58; merged into feature/attack-types in cc14a64 |
| Re-test | 2026-11-27 on PC A: Pass (Test Log rows 35 to 39). 2026-11-29 on a family member's computer without Python (row 55): Python 3.14.10, installed from the python.org page that `ALGOGUARD.cmd` opens, was accepted and AlgoGuard set up: Pass. `ALGOGUARD.cmd`'s own install of Python did not work there; that is DEF-38. (Row 54, a friend's computer, already had Python 3.14.6 and did not test this case) |

**Steps:** on a computer that has Python 3.14.10 (python.org's current 3.14) and no 3.14.6, unzip
`AlgoGuard-analyst-0.6.1+498d7f0.zip` and double-click `ALGOGUARD.cmd`. By hand: open python.org's
3.14.6 page, which now says "Python 3.14.6 has been superseded by Python 3.14.10".

**Expected:** AlgoGuard uses a Python it can safely run, or `ALGOGUARD.cmd` gets one by itself;
nobody has to look for an older Python on python.org.

**Actual:** `ALGOGUARD.cmd` says "This computer has a Python 3.14 that AlgoGuard cannot use:
AlgoGuard needs exactly Python 3.14.6" and opens the 3.14.6 page, which points to 3.14.10; the
3.14.6 installer most likely refuses to install over a newer 3.14. On PC A, 0.6.1's code on Python
3.14.10 says "Models need Python 3.14.6; this installation runs Python 3.14.10" (model check) and
"AlgoGuard needs Python 3.14.6; this is 3.14.10" (window). A computer with no Python 3.14 still
installed, because python.org still serves the 3.14.6 installer (checked 2026-11-27).

**Cause:** 0.6.1 pinned the exact Python release in `find_python.cmd`, the window,
`SETUP_ALGOGUARD.cmd` and the model check, although an update within 3.14 keeps the same packages
and reads the same model files: model 72 gives identical scores on 3.14.6 and 3.14.10
(`test-results/python_3_14_10/`).

## DEF-37 A cloud test reads the outbox before its writer has stored the events (CI only)

| Field | Value |
|---|---|
| Found by | TC3-03 in CI on the 0.7 release (C3-UNT-01, Cel Hendrix N. San Miguel) |
| Date found | 2026-11-28 |
| Severity / Priority | Low (test only) / Medium (CI on main was red) |
| Build | cccca78 (main, release 0.7.0) |
| Environment | GitHub Actions, windows-latest: the Python 3.14.6 job of CI run 46052779003 (first symptom) and the Python 3.14.10 job of run 46055066639 (second symptom); the other job of each run passed |
| Status | Closed |
| Fixed in commit | 2362249: the test waits for the outbox writer (the suite's `drained()` helper) before reading the event table; 2931b11: it tries a 503 answer again, twice at most; d81fe9a: that retry loop rewritten after CI's type check (Test Log row 45) |
| Re-test | 2026-11-28 on PC A: with the writer slowed past the 1 s wait, the old test fails with CI's KeyError and the fixed one passes 3 of 3; with injected 503s from the fake cloud, the old logic gets CI's 503s and the fixed test passes (Test Log rows 42 and 44). CI run 46058944786 on d81fe9a: Pass on Python 3.14.6 and 3.14.10 (row 46) |

**Steps:** run `tests/test_cloud_app.py::test_concurrent_bearer_requests_never_swap_identities`
on a computer whose disk takes more than a second to commit a group of outbox writes (CI runner),
or with `test-results/release_0_7/slow_writer_plugin.py`.

**Expected:** the test checks every answered prediction against its stored owner.

**Actual:** KeyError at `tests/test_cloud_app.py:223`: an event the app had answered with was not
in the outbox's event table yet. With that fixed, the next CI run showed a second weak spot: one
of the 20 concurrent predictions got 503 "The cloud is unavailable", because one of the app's
calls to the in-process fake cloud failed on the busy runner (no error in the fake itself; not
reproduced on PC A even with every CPU busy).

**Cause:** `POST /predict` waits at most one second for the outbox writer and otherwise answers
"In memory only - not yet saved"; the writer stores the event a moment later. The test read the
table as soon as the answers came back. And a 503 under eight requests at once on a crowded runner
is the app's honest answer, not an identity problem, which is what the test checks. The
application behaves as designed in both cases; only the test was wrong. The test is unchanged since 2026-11-11 and is not part of the 0.7 work: CI had not hit the
slow case before.

## DEF-38 `ALGOGUARD.cmd` installs Python, then says it finds no Python it can use

| Field | Value |
|---|---|
| Found by | DEF-36's install check (Test Log row 55), by the Lead Architect (area of C3-USE-01, Brynt M. Timtiman) |
| Date found | 2026-11-29 |
| Severity / Priority | Medium / High |
| Build | 0.7.0; `ALGOGUARD.cmd` and `find_python.cmd` as on main since ed28879 (the same in the 0.7.0+cccca78 zip) |
| Environment | A family member's Windows computer with no Python before (Windows edition and account type not reported yet) |
| Status | Closed |
| Fixed in commit | aba3004: `ALGOGUARD.cmd`, `SETUP_ALGOGUARD.cmd` and `START_ALGOGUARD.cmd` first check that the files they need are beside them; if not, they only say to extract the zip ("Extract All...") and stop, before any download or install. Tests, analyst guide (step 1 and a troubleshooting row), user manual and README |
| Re-test | 2026-11-30 on PC A: the row 56 script gives only the new message (row 57); on the analyst zip 0.7.0+aba3004, `ALGOGUARD.cmd` opened as from inside the zip gives only the message and the extracted zip sets up (row 58): Pass |

**Steps:** open the AlgoGuard zip without extracting it, double-click `ALGOGUARD.cmd` inside it,
and answer Y to "Install Python and set up AlgoGuard now?".

**Expected:** Python 3.14.10 is installed for the person's Windows account, and the AlgoGuard
window opens and sets AlgoGuard up.

**Actual:** the installer ran and finished, then `ALGOGUARD.cmd` said "The installer finished,
but AlgoGuard still finds no Python it can use: Python or a later 3.14 release, 64-bit, with
Tcl/Tk. Install Python from the page that opens now with the default options, then double-click
this file again." (the version numbers were blank) and opened python.org's 3.14.10 page. After
the Lead Architect installed Python from that page by hand, AlgoGuard set up with no further
problem.

**Cause (found 2026-11-30, Test Log row 56):** the Lead Architect had not unzipped AlgoGuard.
When a file inside a zip is double-clicked, Windows copies only that file to a temporary folder
and runs it there, so `find_python.cmd` was not next to `ALGOGUARD.cmd`. Without it,
`ALGOGUARD.cmd` finds no Python at all, even on a computer that has a usable one, and the
versions in its messages are blank, because `find_python.cmd` sets them: the Lead Architect's
report read "no Python it can use: Python or a later 3.14 release". The installer itself worked.
A copy of `ALGOGUARD.cmd` alone in an empty folder on PC A, which has a usable Python 3.14.6,
gives the same messages (`test-results/release_0_7/def38_reproduction.txt`). So `ALGOGUARD.cmd`
starts a download and an install of Python where it should first say "extract the zip".
