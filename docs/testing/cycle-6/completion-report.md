# AlgoGuard test cycle 6: Test Completion Report (release 0.9, port-scan check)

Version 1.0 · 2026-12-07 · Status: **accepted by the Lead Architect** (2026-12-07) · Plan: `test-plan.md`
(accepted 2026-12-07) · Log: `test-log.md` · Defects: `defects.md` · Board: Testing Kanban, cards
C6-*, DEF-52 to DEF-55

## 1. Verdict

Cycle 6 tested release 0.9, AlgoGuard's port-scan check: one device trying at least 20 distinct
ports of another within 60 seconds is an Attack of type Reconnaissance (port scan), with a Medium
alert. It is the fix for DEF-52, found in cycle 5.

- **DEF-52 is fixed and closed.** The Lead Architect's phone scanned PC A again on live traffic
  with the same app (TC6-06). Of the phone's 125 stored probes, the first 19 kept the model's own
  verdict and **every probe from the 20th port on (106) was Attack, Reconnaissance (port scan),
  with a Medium alert**. In cycle 5, 5 of 235 probes were flagged and none was Reconnaissance.
- **The check does not fire on ordinary traffic.** On PC A's eight recordings of normal use no
  pair of addresses went above 3 distinct ports a minute (TC6-01), and in the live test no other
  address was marked as a scan.
- **Every regression lane passes** on the branch's last commit and on main: offline suite, Ruff,
  Pyright, the browser-script tests, the integration lane with the browser walk, a clean install,
  and CI on Python 3.14.6 and 3.14.10.
- **Release 0.9 is on main and switched on:** merged as 548bb2e and pushed, GitHub's Download ZIP
  checked and set up as a respondent's would be (0.9.0), and the hosted pilot migrated so it takes
  the check's own type.

Three defects were found in the tests themselves, not in AlgoGuard (DEF-53, DEF-54, DEF-55), and
all three are closed. No defect is open.

## 2. Results by card

| Card | Test cases | Result |
|---|---|---|
| C6-DOC-01 Test plan | plan v1.0 | Done; accepted by the Lead Architect on 2026-12-07 |
| C6-UNT-01 The check on its own | TC6-01 | Pass (row 1): 39 tests; cycle 5's stored scan caught at its 20th probe, 18 s in; no hit on PC A's 8 recordings |
| C6-SYS-01 Replays and pages | TC6-02, TC6-05 | Pass (rows 2, 3, 10 to 12): from the 20th port Attack 100%, Reconnaissance, Medium alert, in cloud and local mode; a cloud without the update still takes every flow; a sample replay never reports a scan; the pages read "Reconnaissance (port scan)" with no percentage. The browser walk failed once (row 9, DEF-54), fixed and passing (rows 11, 12) |
| C6-INT-01 The migration | TC6-03 | Pass on the local stack (row 4); the hosted pilot migrated and checked read-only (row 17) |
| C6-REG-01 Regression | TC6-04 | Pass on the branch's last commit 7bf6de1 (row 12) and on main (rows 14 to 16, 19, 21). On the way: DEF-53 (row 5, fixed row 6), the local stack's Edge Function container stopped (row 7, test environment), and DEF-55 (rows 13 and 18, fixed row 19) |
| C6-SYS-02 DEF-52 re-test on live traffic | TC6-06 | Pass (row 20) |
| C6-LOG-01 Test Log and Defect Reports | - | Rows 1 to 21; DEF-53, DEF-54, DEF-55 |
| C6-DOC-02 This report | TC6-07 | This report |

## 3. DEF-52 before and after

| Measure | Cycle 5, TC5-03 (release 0.8.4) | Cycle 6, TC6-06 (release 0.9) |
|---|---|---|
| Session | 101, 3 min 25 s | 102, 3 min 15 s |
| Packets / dropped | 11,993 / 0 | 13,059 / 0 |
| Flows checked / flagged (whole session) | 1,279 / 11 | 1,556 / 1,023 |
| Phone's probes in the 300 stored flows | 235 | 125 |
| Probes flagged | 5 (2.1%) | **106: every probe from the 20th port** |
| Typed Reconnaissance | 0 | **106**, "Reconnaissance (port scan)" |
| Alert | the model's (Exploits, or Unclear) | Medium, "Port scan: 192.168.1.206 tried *n* ports of 192.168.1.217 within 60 s (AlgoGuard's port-scan check)." |
| The model alone on the stored probes | 5 of 235 | 4 of 125 (their type guesses kept) |
| Other addresses marked as a scan | - | none |

Both sessions: PC A on the home Wi-Fi at 192.168.1.217, live capture with "Save every flow",
deployment 5, the Lead Architect's phone at 192.168.1.206 running Fing's "Find open ports", which
found 135, 139 and 445 open both times. Evidence: `test-results/live_deployment_20261203/step3_scan_results.md`
and `test-results/release_0_9/tc6_06_phone_scan_results.md`.

The session's 1,023 flagged flows against 11 fit the scan's later probes being caught as well,
but those lie among the 1,256 flows the pilot did not store (its limit of 300 per session), so
they are known only from the session's totals.

## 4. Defects

| Defect | Severity / Priority | What | Status |
|---|---|---|---|
| DEF-52 (cycle 5) | High / Medium | A phone's port scan on live traffic flagged no more often than harmless traffic, never Reconnaissance | **Closed** 2026-12-07 by TC6-06 |
| DEF-53 | Low / High | An integration test read an alert number without checking it had one (Pyright, 2 errors) | Closed: fixed eb95869, CI's type check 0 errors (row 16) |
| DEF-54 | Low / Medium | The browser walk counted Stop's refusal as a problem when a replay had just ended on its own | Closed: fixed 7bf6de1, walk 83 pages, 0 problems (row 12) |
| DEF-55 | Low / High | Two replay tests gave their replay too little time and could not tell a slow replay from a failed one | Closed: fixed 7a8458a, CI passed (row 21) |

Row 13's failure, first put down to a slow PC A, is the same weakness as DEF-55: the test waited
15 s and could not say why the replay had not got there. The fixed tests now wait as long as the
suite's other storing replays and show the error if a replay fails.

One run failed on the test environment, not on AlgoGuard: row 7 (the local stack's Edge
Function container had stopped, and one sustained-load timing miss whose cause was not
established; both passed when run again, row 8).

## 5. What is left

- **Slow scans and host sweeps are not caught by the check.** A device trying fewer than 20 ports
  a minute stays under its threshold, and one device trying one port on many hosts (a host
  sweep) is a different pattern, left out on purpose: a rule for it would fire on ordinary
  browsing and needs its own evidence first. The model still scores every such flow.
- **Time to the first scan alert depends on the capture.** The check counts flows as the capture
  closes them. In TC6-06 the phone's first 19 probes closed one by one and the rest together, so
  the first scan alert came 19 s after the first probe's verdict.
- **Home-network chatter (part 2 of the Lead Architect's decision).** In TC6-06 the model's
  false alarms on the other stored traffic were 8 of 173 (4.6%), and another device's 66 SSDP
  messages to a group address were among the stored flows. The choice between leaving such alerts
  as they are, marking them Low and grouping them, or not raising them is the Lead Architect's
  (recommended: mark them Low and group them). At acceptance the Lead Architect chose that
  option (B), to be built as release 0.10 and tested in cycle 7.
- **CIC-IDS2017 training data (part 3).** The conversion through AlgoGuard's own flow tracker is
  ready on branch `feature/cic-data`; it needs the dataset's Friday capture downloaded.

## 6. Limits

- **One PC, one home network, one scan app**, as in cycle 5; other scan tools and styles were not
  tried live. Replays covered a 30-port scan in both modes.
- **300 stored flows per session** (the pilot's limit, by design): per-flow detail covers the
  scan's first 125 probes; the rest is known from the session's totals.
- **The check's threshold is fixed** at 20 ports in 60 s, checked against cycle 5's scan and PC
  A's recordings only, not on other networks.

## 7. Evidence

- Test Log rows 1 to 21; `defects.md` (DEF-53 to DEF-55; DEF-52's report is in
  `docs/testing/cycle-5/defects.md`).
- `test-results/release_0_9/`: the clean installs and sustained-load runs on 43cac60 and
  7bf6de1, the browser walks, the GitHub ZIP check and set-up (`verify_github_zip.py`,
  `setup_smoke_github.ps1` and their outputs on 548bb2e), the hosted pilot's migration
  (`pilot_migration_20261207.json`) and TC6-06 (`tc6_06_phone_scan_results.md`).
- Test runs: `test-results/suites_20261206_235118/`, `suites_20261207_080235/`,
  `suites_20261207_083237/`, `suites_20261207_113128/`; CI runs 47723966818, 47739936686 and
  47747473133.
- Board change logs `test-results/board_updates_20261206_cycle6_*.json`,
  `board_updates_20261207_cycle6_*.json`, `board_updates_20261207_cycle5_accepted_pilot.json`,
  `board_updates_20261207_def55.json` and `board_updates_20261207_tc6_06.json`.

## 8. Acceptance

Accepted by the Lead Architect on 2026-12-07. Cycle 6's records close as version 1.0, tagged
`test-cycle-6-v1.0`: the plan (accepted the same day), the Test Log (rows 1 to 21), this report
and the Defect Reports DEF-53 to DEF-55, all closed, with DEF-52 closed by TC6-06. Release 0.9
is on main and switched on (548bb2e; the hosted pilot migrated, row 17).
