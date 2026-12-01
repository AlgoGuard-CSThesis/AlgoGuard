# AlgoGuard test cycle 3: Test Completion Report (release 0.7)

Version 1.1 · 2026-12-01 · Status: **accepted by the Lead Architect** · Plan: `test-plan.md` · Log:
`test-log-v1.1.md` · Defects: `defects.md` · Board: Testing Kanban, cards C3-*, DEF-34 to DEF-38

Version 1.0, accepted on 2026-11-30 and tagged `test-cycle-3-v1.0`, stays unchanged in
`completion-report.md`.

## Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-11-30 (drafted 2026-11-27) | The cycle, the switch-on and DEF-34 to DEF-38 (Test Log rows 1-58); accepted |
| 1.1 | 2026-12-01 | The two items carried forward passed on PC A's own installation with release 0.8.1: TC3-27 and TC3-28's in-app part (Test Log v1.1 rows 59 and 60); accepted |

## 1. Verdict

**Version 1.1, 2026-12-01.** Both items carried forward passed on PC A's own installation, signed
in to the hosted pilot. They ran with release 0.8.1, which names attack types with 0.7's code and
the same bundle (deployment 5), because main had moved on to 0.8 before a live session was
possible. TC3-27: in a live session the model called 4 of the first 300 flows Attack, all false
alarms on ordinary use, and each one has a type (Fuzzers 3, Exploits 1). TC3-28's in-app part:
those typed predictions are in the hosted pilot, and an address's page showed its alert's type
(Exploits). Every test case of the cycle is now executed.

**Version 1.0:**

Release 0.7 (attack types and the response guide) passed its cycle on the final commit 863dce9
of `feature/attack-types`. Two defects were found and fixed. Two test cases wait, by design, for
the evaluation of 0.6.1 to end: the live browsing capture (TC3-27) and the switch-on smoke on the
hosted pilot (TC3-28). Recommendation: switch on after the last respondent, in the order of
`docs/MAINTAINER_GUIDE.md` section 5.

DEF-36 came later, from the evaluation of 0.6.1: a respondent could not get a Python that AlgoGuard
accepted, because it needed exactly 3.14.6. It was fixed on main (ed28879: Python 3.14.6 or any
later 3.14, and `ALGOGUARD.cmd` installs 3.14.10) and merged into 0.7 (cc14a64), where the offline
checks passed again on Python 3.14.6 and 3.14.10. On 29 November a friend of the Lead Architect
set up 0.7 from GitHub (row 54), but that computer already had Python 3.14.6. The install check
then ran on a family member's computer without Python (row 55): Python 3.14.10 from python.org's
current page was accepted, so DEF-36 is closed, but `ALGOGUARD.cmd`'s own install of Python
finished without AlgoGuard finding that Python, and the Lead Architect had to install it by hand
from the page it opened. That was DEF-38: AlgoGuard had not been unzipped, so `ALGOGUARD.cmd`
ran without `find_python.cmd` beside it (row 56). Since aba3004 the start files say "extract the
zip first" before they download anything (rows 57 and 58); the analyst package is now
0.7.0+aba3004.

**Decision, 2026-11-28:** the Lead Architect chose to put 0.7 on main during the evaluation,
instead of after the last respondent. `feature/attack-types` was merged into main as cccca78
(the same files as the tested branch; analyst package 0.7.0+cccca78). Until the switch-on, a 0.7
computer shows "Attack types are not available with this model" and uploads untyped; TC3-28 runs
after the switch-on. Later the same day the Lead Architect decided to proceed with 0.7:
respondents get the 0.7.0+cccca78 package. The switch-on bundle was built and checked (local model
97, Test Log row 50), and at the Lead Architect's word ("just update it to 0.7") the pilot was
switched on at 06:01 to 06:05: the migration applied, and the bundle published as deployment 5 on
the second attempt (the first stopped during the upload and left nothing behind; rows 51 and 52).
TC3-28's cloud checks passed (row 53); its in-app part on PC A is still to do.

DEF-37 came from CI on that merge: a cloud test read the outbox before its writer had stored the
events on a slow CI disk, and the next run failed it on one 503 from the in-process fake cloud.
Only the test was wrong; it now waits for the writer and tries a 503 again.

## 2. Results by card

| Card | Test cases | Result |
|---|---|---|
| C3-DOC-01 Test plan | plan v1.0 | Done |
| C3-ENV-01 Environment | TC3-01, TC3-02 | Pass |
| C3-UNT-01 Unit, lint, type check | TC3-03 to TC3-06 | Pass on 863dce9: 846 passed, ruff clean, pyright 0, node 11; again on cc14a64 with DEF-36 merged: 872 passed on Python 3.14.6, 858 on 3.14.10 |
| C3-INT-01 Integration | TC3-07, TC3-08 | Pass on 863dce9: 108 passed, 5 skipped; the same again on main (2818ca4) |
| C3-SYS-01 Type model quality | TC3-09 to TC3-11 | Pass: protocol before training; ship rule met (67.7% named, 87.7% right) |
| C3-SYS-02 Types on the pages | TC3-12 to TC3-17 | Pass after DEF-35 |
| C3-SEC-01 Response guide safety | TC3-18 to TC3-20 | Pass |
| C3-PRF-01 Performance | TC3-21 | Pass: type step median 5-6 ms |
| C3-USE-01 Usability | TC3-22 | Pass after DEF-34, and again on main (65 pages, 0 problems, 0 overflow); setup of 0.7 from GitHub on a friend's computer (Python 3.14.6 already there); on a computer without Python, AlgoGuard accepted Python 3.14.10 (DEF-36 closed); opened inside its zip it could not find Python (DEF-38), fixed in aba3004 |
| C3-REG-01 Regression and compatibility | TC3-23 to TC3-26 | Pass: identical scores; 0.6.1 loads the bundle; clean install 0.7.0+863dce9 and again on main (0.7.0+d81fe9a); bundle tool refusals; the real switch-on bundle (local model 97): identical scores, the publish checks pass |
| (switch-on) | TC3-28 | Pass. Cloud part (rows 51 to 53): migration applied, bundle active as deployment 5, accepted by the 0.7 manifest check, the same compatibility fields as deployment 4. In-app part on PC A (row 60, with 0.8.1): typed predictions in the hosted pilot, a type on an address's page |
| (deferred) | TC3-27 | Pass (row 59, with 0.8.1): every live false alarm typed (Fuzzers 3, Exploits 1 of 300 flows) |

## 3. Defects

| ID | Severity | Found by | Fixed in | Re-test |
|---|---|---|---|---|
| DEF-34 Type column made the feed and the Alerts table too wide at 1366 px | Medium | TC3-22 | d77f4d3 | Pass (10:17, 10:35) |
| DEF-35 Guide mentioned "the command below" with no command shown | Low | TC3-15 | 4156584 | Pass (10:43) |
| DEF-36 AlgoGuard accepted only Python 3.14.6, and python.org now points to 3.14.10 | High | A respondent (0.6.1 evaluation) | ed28879 on main, merged in cc14a64 | Pass on PC A, and on a family member's computer without Python (row 55) |
| DEF-37 A cloud test read the outbox too early, then failed on one 503 from the fake cloud (test only) | Low | CI on cccca78 and 9c6db0d | 2362249, 2931b11, d81fe9a | Pass: on PC A (slowed writer, injected 503s) and CI on d81fe9a, both Pythons (28 Nov 03:56) |
| DEF-38 `ALGOGUARD.cmd` installs Python, then says it finds no Python it can use | Medium | DEF-36's install check (row 55) | aba3004 | Pass: on PC A and on the zip 0.7.0+aba3004 (rows 57, 58) |

Found during the build, before the cycle, and fixed then (not counted as cycle defects): the
legacy monitor and the 6A latency harness read the live scorer's old reply (5818d60), a shared
test-record leak (9a04c30) and 13 type-checker findings (a4da8ae).

**Observation, not a 0.7 defect:** with the browser walk's very long test computer names, the
Alerts table needs sideways scrolling for Status, Review and Description at 1366 px. A baseline
walk on 0.6.1 (498d7f0) shows the same, so it is older than this release. Real computer names are
usually shorter; whether to shorten the Computer column is the Lead Architect's call.

## 4. Limits and risks carried into switch-on

- **Types on live attacks are untested,** like attack detection itself.
- **False alarms get types too.** On PC A's ordinary browsing most false alarms were typed
  Exploits, so their guide says "block the address, then check this PC". The guide warns about
  false alarms first.
- **Rare and look-alike types:** DoS, Analysis and Backdoor are mostly "Type unclear"; Shellcode,
  Worms and Backdoor are never named; the test's 228 Generic rows were named correctly only 20.6%
  of the time.
- **Switch-on order matters:** cloud migration first, then the bundle, then the computers. A
  computer on 0.6.1 ignores the types. PC B reports 0.6.1+498d7f0, so it keeps detecting and
  shows types only after it gets 0.7.

## 5. Evidence

- `test-results/attack_types_check_20261127/`, `test-results/attack_types_v1/` (model work)
- `test-results/release_0_7/`: `bundle_checks.json`, `old_client_check.txt`,
  `ui_walk_cb125d9.json`, `ui_walk_863dce9.json`, `ui_walk_baseline_498d7f0.json`,
  `clean_install_863dce9.json`; on main: `setup_smoke_cccca78.txt`, `ui_walk_main_2818ca4.json`,
  `clean_install_d81fe9a.json`; DEF-37: `def37_reproduction.txt`, `slow_writer_plugin.py`;
  switch-on preparation: `check_real_bundle.py`, `real_bundle_model_97.json`,
  `pilot_dry_run_20261128.txt`; switch-on: `switch_on_20261128.txt`, `publication_state.py`,
  `publish_with_timings.py`, `pilot_switchon_check.py`, `pilot_switchon_check.json`; a
  friend's setup: `friend_setup_20261129.jpg`; DEF-38: `def38_not_unzipped.ps1`,
  `def38_reproduction.txt`, `def38_retest.txt`, `setup_smoke_aba3004.txt`
- `test-results/python_3_14_10/` (DEF-36: Python 3.14.10 checks, identical model scores, the
  download dry runs, both suites)
- `test-results/board_updates_20261127_*.json` to `board_updates_20261130_*.json` (board
  changes)
- Version 1.1: `test-results/release_0_8_1/pilot_live_pc_a.py` and `pilot_live_pc_a.json` (PC A's
  live session in the hosted pilot, counts only; cycle 4 Test Log v1.1 row 63) and cycle 4's
  TC4-25 (row 64)

## 6. Acceptance

Version 1.0 was accepted by the Lead Architect on 2026-11-30 ("accept") and tagged
`test-cycle-3-v1.0`, with two items carried forward: TC3-27, the live browsing capture, and
TC3-28's in-app part on PC A (a type on the pages and a typed prediction in the cloud).

Version 1.1 records those two items, both passed. It was accepted by the Lead Architect on
2026-12-01 ("accept"), which closes cycle 3's records as version 1.1, tagged `test-cycle-3-v1.1`.
Every test case of the cycle is executed.
