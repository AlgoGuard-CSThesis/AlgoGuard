# AlgoGuard test cycle 4: Test Completion Report (release 0.8)

Version 1.0 draft · 2026-11-30 · Status: **draft, for the Lead Architect's acceptance** · Plan:
`test-plan.md` · Log: `test-log.md` · Defects: `defects.md` · Board: Testing Kanban, cards C4-*,
DEF-39 and DEF-40

## 1. Verdict

Release 0.8 (who is connecting: directions, grouped alerts, addresses and Block, in a left-menu
layout) passed its cycle on `feature/0.8`. Two defects were found and fixed: DEF-39 (the new menu
narrowed the alert tables at 1366 px) and DEF-40 (an older test read the address pair as one piece
of HTML). Three test cases wait, by design, for the Lead Architect: a real Block and Unblock on PC A
(TC4-25), the switch-on on the hosted pilot (TC4-26) and live capture on PC A (TC4-27).

Recommendation: merge `feature/0.8` into main and switch it on in the order of section 4, after the
Lead Architect's OK. The analyst package is 0.8.0+fb33aca
(`C:\Users\Public\Downloads\AlgoGuard-analyst-0.8.0+fb33aca.zip`, 90 files, SHA-256
7218E0CA03E989F9015B0100C0AC3F93DA33C80EEF0BC02615F7E34C8C6933B2); the commits after it change
tests and records only.

**What it changes for a person (TC4-11).** On four recordings of PC A's own browsing (9.6 minutes,
2,326 flows) the active model raised 115 alerts, all false alarms. 0.7 showed all 115; 0.8's default
Incoming tab shows 12, about 90% fewer, because browsing is outgoing. Outgoing alerts are kept and
one click away. Grouping by address barely helps on browsing (106 groups, one per site); it is for
one address acting many times, such as a scan.

## 2. Results by card

| Card | Test cases | Result |
|---|---|---|
| C4-DOC-01 Test plan | plan v1.0 | Done |
| C4-ENV-01 Environment | TC4-01, TC4-02 | Pass |
| C4-UNT-01 Unit, lint, type check | TC4-03 to TC4-06 | Pass on ba15183: 1,009 passed, 1 skipped (Test Log row 13); ruff clean, pyright 0, node 11 on fb33aca. DEF-40 found by the first final run on fb33aca and fixed |
| C4-INT-01 Integration | TC4-07, TC4-08 | Pass on 44a6a48: 124 passed, 5 skipped (the Edge Function tests passed once the stopped local container was started) |
| C4-SYS-01 Directions | TC4-09 to TC4-11 | Pass: 115 alerts to 12 on the Incoming tab |
| C4-SYS-02 The 0.8 pages | TC4-12 to TC4-16 | Pass |
| C4-SEC-01 Block safety | TC4-17 to TC4-20 | Pass (fake PowerShell; no test changed a firewall) |
| C4-USE-01 Usability | TC4-21 | Pass after DEF-39: 81 pages, 0 problems, 0 overflow; screenshots checked at 1366 px |
| C4-REG-01 Regression and compatibility | TC4-22 to TC4-24 | Pass: 0.7 uploads accepted by the 0.8 database; clean install 0.8.0+fb33aca with the real bundle; the guide without a direction unchanged |
| (deferred) | TC4-25 to TC4-27 | Not executed |

## 3. Defects

| Defect | Severity | Found by | Fixed in | Status |
|---|---|---|---|---|
| DEF-39 The left menu leaves the alert tables too narrow at 1366 px | Medium | Inspection before TC4-21 | fa2d1ed (icon strip from 992 to 1439 px), fb33aca (names, address pairs and type lists wrap) | Closed |
| DEF-40 A test reads the address pair as one piece of HTML | Low (test only) | TC4-03 | ba15183 | Closed |

Found and fixed before their commits, so not counted as defects: Python counts multicast addresses
as global (AlgoGuard counts them as your network; TC4-09), and the Incoming tab left out alerts
without a direction without saying so (it now announces them and links to them; TC4-13).

## 4. Switching 0.8 on (needs the Lead Architect's OK)

1. Merge `feature/0.8` into main and push; CI runs on Python 3.14.6 and 3.14.10.
2. `cloud_migrate.py --status`, then `--dry-run`, then `--yes` on the hosted pilot: it applies only
   `20261130010000_network_sides.sql`. It adds a column and three functions; 0.7 and 0.6.1 computers
   keep uploading (TC4-22). Undo is not needed for older computers; the column stays empty for them.
3. Respondents who update get the 0.8.0 package. Until a computer runs 0.8 its flows have no
   direction, so its alerts appear under All (and the Incoming tab says so).
4. TC4-25: on PC A, open an address seen in live capture and press Block, answer Yes to Windows,
   check the Blocked page and Windows Defender Firewall (group AlgoGuard), then Unblock.
5. TC4-27 with TC3-27: a live browsing capture on PC A in an administrator terminal, to see the
   directions on real traffic.

## 5. Limits and risks

- **Same model, same false-alarm rate.** 0.8 changes what is shown first, not how often normal
  browsing is flagged (about 4 in 100 flows). About 1.25 incoming alerts a minute remained on the
  recordings.
- **Directions depend on seeing the start of a connection.** A connection already open when
  capture starts can be seen from its second side and counted the wrong way round.
- **Names are kept on each PC.** An administrator looking at another computer's addresses sees no
  names.
- **Block acts on this PC only** and stays until unblocked, even after AlgoGuard is removed (the
  guide says so). It needs Windows' permission prompt; it was tested with a fake PowerShell and the
  read-only commands on PC A; a real block waits for TC4-25.
- **Wide screens and long names.** With the walk's 30-character test computer names, Each alert
  still scrolls its Description column sideways at 1366 px, as before 0.7.

## 6. Evidence

- Test Log rows 1 to 28; defects DEF-39, DEF-40.
- `test-results/release_0_8/measure_directions.md` and `.json` (TC4-11).
- `test-results/release_0_8/ui/` (walk report and screenshots, TC4-21).
- `test-results/release_0_8/clean_install.json` (TC4-23).
- Board change logs `test-results/board_updates_20261130_*.json`.

## 7. Acceptance

Waiting for the Lead Architect. On acceptance the records are tagged `test-cycle-4-v1.0`.
