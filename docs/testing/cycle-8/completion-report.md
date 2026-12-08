# AlgoGuard test cycle 8: Test Completion Report (releases 0.11 to 0.11.2: updates, CSV paste, logo shortcut)

Version 1.0 · 2026-12-08 · Status: **accepted by the Lead Architect** (2026-12-08) · Plan:
`test-plan.md` (v1.1, accepted 2026-12-08) · Log: `test-log.md` · Defects: `defects.md` · Board:
Testing Kanban, cards C8-*, DEF-56 and DEF-57

## 1. Verdict

Cycle 8 tested release 0.11 and the two patch releases that followed it on the same day:

- **0.11.0:** updates from the AlgoGuard window (only the files that changed, each checked
  against GitHub's own fingerprint) and pasting one CSV row into Manual Prediction;
- **0.11.1:** documents only, made to run the first real update through the window (TC8-08);
- **0.11.2:** an **AlgoGuard** shortcut with the logo in the AlgoGuard folder and on the Desktop,
  since Windows shows the same icon on every `.cmd` file.

The results:

- **Updates work end to end, on the real GitHub and through the real window.** A respondent's
  installation updated itself twice on PC A: from 0.11.0 to 0.11.1 (2 files, TC8-08) and from
  0.11.1 to 0.11.2 (12 files, TC8-10). Each time the window stopped AlgoGuard, swapped the files
  and reopened (in TC8-08 it also started AlgoGuard again by itself). The settings, the
  installation's identity, the deployed model and the Python environment stayed byte for byte
  the same, and the hosted pilot kept the same approval and saw the new version.
- **An update downloads a fraction of the ZIP.** From 0.10.0 to 0.11.0 an update is 21 files,
  341 KB, against GitHub's 66 MB ZIP (TC8-06).
- **A pasted CSV row fills every field** of Manual Prediction, in cloud and local mode and in a
  real browser under the page's security policy (TC8-01, TC8-05).
- **The logo shortcut works on a real installation.** After the update to 0.11.2 the window made
  both shortcuts, and the Desktop icon opened AlgoGuard (TC8-10).
- **Every regression lane passes** on the branches' last commits and on main: the offline suite,
  Ruff, Pyright, the browser-script tests, the integration lane with the browser walk, a clean
  install, sustained load, and CI on Python 3.14.6 and 3.14.10 for each of the three releases.
  GitHub's Download ZIP was checked after each release.

Two defects were found and fixed before release 0.11.2 reached anyone: DEF-56 in the tests and
DEF-57 in AlgoGuard. Both are closed. No defect is open.

## 2. Results by card

| Card | Test cases | Result |
|---|---|---|
| C8-DOC-01 Test plan | plan v1.0, v1.1 | Done; v1.1 adds 0.11.1, 0.11.2 and TC8-10. Accepted by the Lead Architect on 2026-12-08 |
| C8-UNT-01 Unit tests of the CSV paste and the update check | TC8-01, TC8-02, TC8-03 | Pass (rows 1 to 3): the paste box (10 tests on the page's own code with the real sample files), the release check (15 tests), which files change and the path rules (30 tests) |
| C8-INT-01 Updates on a real repository and the real GitHub | TC8-04, TC8-06 | Pass (rows 4, 6, 12): download, swap, undo, recovery after a stop, the lock; GitHub's ZIP of main planned no change, two edits planned exactly two files, and 0.9.0 and 0.10.0 folders updated to equal the newer ZIP byte for byte |
| C8-SYS-01 The window's Update and the paste box in use | TC8-05 | Pass (rows 5, 8, 9): the Updates line and Update button, a whole update through the real window against the real GitHub, and the paste box in Microsoft Edge at 1366 px and 390 px |
| C8-REG-01 Regression and compatibility | TC8-07 | Pass: every lane on dd079db (row 8); on main for 0.11.0 (rows 10, 11, 13), 0.11.1 (rows 14, 16, 17) and 0.11.2 (rows 25, 26); the 0.11.2 branch's lanes (rows 19, 21, 23) |
| C8-SYS-02 The first real update through the window | TC8-08 | Pass (row 15) |
| C8-SYS-03 The AlgoGuard logo shortcut | TC8-10 | Pass (rows 18, 20, 22, 24), with DEF-56 and DEF-57 found and fixed on the way |
| C8-LOG-01 Test Log and Defect Reports | - | Rows 1 to 26; DEF-56, DEF-57 |
| C8-DOC-02 This report | TC8-09 | This report, accepted by the Lead Architect on 2026-12-08 |

## 3. The updates in numbers

| Update | How | Files | Packages | Kept |
|---|---|---|---|---|
| 0.9.0 to 0.10.0 | scripted, real GitHub (row 6) | 27 (590 KB; ZIP 59 MB) | no | settings, identity, data, `venv/`, test records |
| 0.10.0 to 0.11.0 | scripted, real GitHub (row 12) | 21 (341 KB; ZIP 66 MB) | no | the same |
| 0.9.9 to 0.10.0 | the real window, real GitHub (row 9) | 3 | no | settings |
| **0.11.0 to 0.11.1** | **the real window on PC A, with the Lead Architect (row 15)** | **2** | no | settings, identity, model, `venv/`; pilot approval; version 0.11.1 reported |
| **0.11.1 to 0.11.2** | **the real window on PC A, with the Lead Architect (row 24)** | **12** | no | the same; version 0.11.2 reported |

After every update the folder equalled GitHub's files and the Updates line said "Up to date".
Only a respondent on 0.10.0 or older downloads AlgoGuard once more: their window has no Update
button.

## 4. Defects

| Defect | Severity / Priority | What | Status |
|---|---|---|---|
| DEF-56 | Low / Medium | On PC A a new Tk window in a test run now and then failed to read one of Tk's own files, and a window test was then skipped at random (test only) | Closed: fixed 035f545, the fixture tries again; CI passed (row 26) |
| DEF-57 | Low / High | A Desktop AlgoGuard shortcut whose folder had been deleted was kept for good, and the new installation never replaced it | Closed: fixed 717ee3e; a real update made both shortcuts (row 24); CI passed (row 26) |

Two failures were found in review before their code was committed and are not counted as
defects: main's empty folder markers, which the path rules would have refused and so stopped
every real update (row 3), and the window's buttons turning back on in the middle of an update
(row 5). The Tk start failure had been seen once before in this cycle (row 5) and put down to
PC A's Python; it became DEF-56 when it skipped a new test at random.

## 5. What is left

- **Respondents on 0.10.0 or older** download GitHub's ZIP once more to get the Update button;
  from 0.11.0 on, the window updates AlgoGuard.
- **Updates trust GitHub and git's fingerprints, without a signature**, as chosen; a git clone
  and a slim package are not updated by the window (it says to use git, or to download once).
- **One pasted row** fills the form; pasting several rows was left out.
- **Why PC A's Tcl now and then cannot read its own files** was not established (DEF-56); the
  tests now try a Tk window three times before skipping.
- **GitHub's CI warns that its actions target Node.js 20** (`actions/checkout@v4`,
  `actions/setup-node@v4`, `actions/setup-python@v5`), which GitHub now runs on Node.js 24.
  CI passes; moving to newer versions of these actions is a small maintenance step.
- **CIC-IDS2017 training data (part 3 of the 2026-12-06 design) was dropped by the Lead
  Architect on 2026-12-08** and the conversion stopped. The code stays on branch
  `feature/cic-data` on PC A (not on GitHub); its work folder was removed.
- **The test installation was deleted** on 2026-12-08 at the Lead Architect's word, with its
  Desktop shortcut. Its entry on the hosted pilot was left approved, as the Lead Architect
  chose; it no longer reports.

## 6. Limits

- **One PC.** The real updates ran on PC A with one test installation; other respondents'
  computers were not updated in this cycle.
- **Windows 11 only**, as AlgoGuard's window is; the shortcut uses Windows' own shortcut maker.
- **The hosted pilot was only read** in this cycle: no migration (0.11 changes no cloud table or
  function).

## 7. Evidence

- Test Log rows 1 to 26; `defects.md` (DEF-56, DEF-57).
- `test-results/release_0_11/`: the window pictures, the real-GitHub checks (`real_github_check.py`
  with its outputs on e12421a and dcbadf4), the window rehearsal, the clean install and
  sustained load on dd079db, the browser walk, the GitHub ZIP check and set-up on dcbadf4
  (`verify_github_zip.py`, `setup_smoke_github.ps1`).
- `test-results/release_0_11_1/`: TC8-08 (`snapshot.py`, `compare.py`, before and after, the
  pilot before and after) and the ZIP check on 388e299.
- `test-results/release_0_11_2/`: TC8-10 (before and after, the pilot before and after) and the
  ZIP check on 642d2f4.
- Test runs: `test-results/suites_20261208_140552/`, `suites_20261208_144658/`,
  `suites_20261208_180807/`, `suites_20261208_192046/`, `suites_20261208_200221/`,
  `suites_20261208_201213/`; CI runs 48007626330, 48045334611 and 48058785289.
- Board change logs `test-results/board_updates_20261208_cycle8_*.json`.

## 8. Acceptance

Accepted by the Lead Architect on 2026-12-08. Cycle 8's records close as version 1.0, tagged
`test-cycle-8-v1.0`: the plan (v1.1, accepted the same day), the Test Log (rows 1 to 26), this
report and the Defect Reports DEF-56 and DEF-57, both closed. Releases 0.11.0, 0.11.1 and 0.11.2
are on main (dcbadf4, 388e299, 642d2f4) and on GitHub.
